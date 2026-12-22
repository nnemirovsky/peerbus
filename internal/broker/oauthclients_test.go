package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/oauth"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/webhook"
)

const registerRedirect = "http://localhost:8123/callback"

// register posts a registration request body to the broker.
// has reports whether a document of id is cached, fresh or not.
func (c *documentCache) has(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.entries[id]
	return ok
}

func (tb *testBroker) register(t *testing.T, body string) reply {
	t.Helper()
	return tb.send(t, http.MethodPost, "/oauth/register", map[string]string{"Content-Type": "application/json"}, []byte(body))
}

// oauthErrorOf checks that a reply is an OAuth error with the code and the
// status, in the OAuth shape, and returns its description.
func oauthErrorOf(t *testing.T, r reply, status int, code string) string {
	t.Helper()
	var body map[string]string
	if err := json.Unmarshal(r.body, &body); err != nil {
		t.Fatalf("status %d: the body is no OAuth error: %s", r.status, r.body)
	}
	if r.status != status || body["error"] != code {
		t.Fatalf("answer = %d %v, want %d %s", r.status, body, status, code)
	}
	if got := r.header.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := r.header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
	for k := range body {
		if k != "error" && k != "error_description" {
			t.Errorf("the error carries a %q member", k)
		}
	}
	if d := body["error_description"]; !oauth.ValidDescription(d) {
		t.Errorf("description %q is not RFC 6749 text", d)
	}
	return body["error_description"]
}

func TestRegister(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	r := tb.register(t, `{
		"redirect_uris": ["`+registerRedirect+`", "https://client.example/cb?x=1"],
		"client_name": "Example Client",
		"token_endpoint_auth_method": "private_key_jwt",
		"application_type": "native",
		"grant_types": ["authorization_code"],
		"scope": "bus offline_access",
		"client_uri": "https://client.example/",
		"logo_uri": "https://client.example/logo.png",
		"contacts": ["a@client.example"],
		"client_secret": "x",
		"jwks": {}
	}`)
	if r.status != http.StatusCreated {
		t.Fatalf("status = %d: %s", r.status, r.body)
	}
	if got := r.header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
	var got map[string]any
	if err := json.Unmarshal(r.body, &got); err != nil {
		t.Fatal(err)
	}
	id, _ := got["client_id"].(string)
	if !strings.HasPrefix(id, "pbcl_") || len(id) != len("pbcl_")+22 {
		t.Errorf("client_id = %q, want pbcl_ and 22 characters", id)
	}
	want := map[string]any{
		"client_id":           id,
		"client_id_issued_at": float64(tb.clock.Now().Unix()),
		"client_name":         "Example Client",
		"redirect_uris":       []any{registerRedirect, "https://client.example/cb?x=1"},
		// Both grant types whatever the client asked: every exchange issues a
		// refresh token, and the answer says what was registered.
		"grant_types":                []any{"authorization_code", "refresh_token"},
		"response_types":             []any{"code"},
		"token_endpoint_auth_method": "none",
		"application_type":           "native",
	}
	wantJSON, _ := json.Marshal(want)
	gotJSON, _ := json.Marshal(got)
	if string(gotJSON) != string(wantJSON) {
		t.Errorf("answer = %s\nwant     %s", gotJSON, wantJSON)
	}
	for _, leak := range []string{"client_secret", "registration_access_token", "client_uri", "logo_uri", "contacts", "jwks", "scope"} {
		if _, ok := got[leak]; ok {
			t.Errorf("the answer echoes %q", leak)
		}
	}

	c, err := tb.store.GetClient(id)
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	if c.Name != "Example Client" || c.ApplicationType != "native" || len(c.RedirectURIs) != 2 || c.RedirectURIs[1] != "https://client.example/cb?x=1" {
		t.Errorf("stored client = %+v", c)
	}
	if logs := tb.log.String(); !strings.Contains(logs, "oauth client registered") || !strings.Contains(logs, id) {
		t.Errorf("the registration is not logged: %s", logs)
	}
}

func TestRegister_Defaults(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	r := tb.register(t, `{"redirect_uris":["`+registerRedirect+`"]}`)
	if r.status != http.StatusCreated {
		t.Fatalf("status = %d: %s", r.status, r.body)
	}
	var got map[string]any
	if err := json.Unmarshal(r.body, &got); err != nil {
		t.Fatal(err)
	}
	if got["grant_types"].([]any)[1] != "refresh_token" || got["token_endpoint_auth_method"] != "none" {
		t.Errorf("defaults = %v", got)
	}
	if _, ok := got["client_name"]; ok {
		t.Errorf("a client without a name gets one: %v", got)
	}
}

func TestRegister_Refusals(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	bigName := strings.Repeat("a", 101)
	tests := []struct {
		name string
		body string
		code string
	}{
		{"not json", `nope`, oauth.CodeInvalidClientMetadata},
		{"not an object", `[]`, oauth.CodeInvalidClientMetadata},
		{"null", `null`, oauth.CodeInvalidClientMetadata},
		{"no redirect uris", `{}`, oauth.CodeInvalidRedirectURI},
		{"empty redirect uris", `{"redirect_uris":[]}`, oauth.CodeInvalidRedirectURI},
		{"private use scheme", `{"redirect_uris":["myapp://cb"]}`, oauth.CodeInvalidRedirectURI},
		{"http non loopback", `{"redirect_uris":["http://client.example/cb"]}`, oauth.CodeInvalidRedirectURI},
		{"fragment", `{"redirect_uris":["https://client.example/cb#x"]}`, oauth.CodeInvalidRedirectURI},
		{"reserved query name", `{"redirect_uris":["https://client.example/cb?code=1"]}`, oauth.CodeInvalidRedirectURI},
		{"bidi override in the name", `{"redirect_uris":["` + registerRedirect + `"],"client_name":"Good\u202eevil"}`, oauth.CodeInvalidClientMetadata},
		{"newline in the name", `{"redirect_uris":["` + registerRedirect + `"],"client_name":"a\nb"}`, oauth.CodeInvalidClientMetadata},
		{"empty name", `{"redirect_uris":["` + registerRedirect + `"],"client_name":""}`, oauth.CodeInvalidClientMetadata},
		{"long name", `{"redirect_uris":["` + registerRedirect + `"],"client_name":"` + bigName + `"}`, oauth.CodeInvalidClientMetadata},
		{"unknown grant type", `{"redirect_uris":["` + registerRedirect + `"],"grant_types":["password"]}`, oauth.CodeInvalidClientMetadata},
		{"implicit response type", `{"redirect_uris":["` + registerRedirect + `"],"response_types":["token"]}`, oauth.CodeInvalidClientMetadata},
		{"bad application type", `{"redirect_uris":["` + registerRedirect + `"],"application_type":"desktop"}`, oauth.CodeInvalidClientMetadata},
		{"too large", `{"redirect_uris":["` + registerRedirect + `"],"client_name":"` + strings.Repeat("a", 16<<10) + `"}`, oauth.CodeInvalidClientMetadata},
		{"far too large", `{"x":"` + strings.Repeat("a", 64<<10) + `"}`, oauth.CodeInvalidClientMetadata},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := tb.register(t, tc.body)
			oauthErrorOf(t, r, http.StatusBadRequest, tc.code)
			if strings.Contains(string(r.body), "evil") {
				t.Errorf("the error repeats the input: %s", r.body)
			}
		})
		tb.clock.Advance(time.Minute)
	}

	t.Run("content type", func(t *testing.T) {
		r := tb.send(t, http.MethodPost, "/oauth/register", map[string]string{"Content-Type": "text/plain"}, []byte(`{}`))
		oauthErrorOf(t, r, http.StatusBadRequest, oauth.CodeInvalidRequest)
		r = tb.send(t, http.MethodPost, "/oauth/register", nil, []byte(`{}`))
		oauthErrorOf(t, r, http.StatusBadRequest, oauth.CodeInvalidRequest)
	})
	t.Run("method", func(t *testing.T) {
		r := tb.send(t, http.MethodGet, "/oauth/register", nil, nil)
		oauthErrorOf(t, r, http.StatusMethodNotAllowed, oauth.CodeInvalidRequest)
		if got := r.header.Get("Allow"); got != http.MethodPost {
			t.Errorf("Allow = %q", got)
		}
	})
}

func TestRegister_OffWithoutFacade(t *testing.T) {
	tb := newTestBroker(t)
	wantError(t, tb.send(t, http.MethodPost, "/oauth/register", map[string]string{"Content-Type": "application/json"}, []byte(`{}`)), "not_found")
}

func TestRegister_RateLimit(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""), withOption(func(s *Service) { s.maxClients = 0 }))
	body := `{"redirect_uris":["` + registerRedirect + `"]}`
	for i := range registerLimit {
		if r := tb.register(t, body); r.status != http.StatusCreated {
			t.Fatalf("registration %d: %d %s", i, r.status, r.body)
		}
	}
	r := tb.register(t, body)
	oauthErrorOf(t, r, http.StatusTooManyRequests, oauth.CodeTemporarilyUnavailable)
	secs, err := strconv.Atoi(r.header.Get("Retry-After"))
	if err != nil || secs < 1 || secs > 60 {
		t.Errorf("Retry-After = %q", r.header.Get("Retry-After"))
	}
	// A refused request costs nothing more, and the bucket refills with time.
	tb.clock.Advance(2 * time.Second)
	if r := tb.register(t, body); r.status != http.StatusCreated {
		t.Errorf("after the wait: %d %s", r.status, r.body)
	}
}

func TestRegister_Eviction(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""), withOption(func(s *Service) { s.maxClients = 3 }))
	var ids []string
	for i := range 3 {
		r := tb.register(t, fmt.Sprintf(`{"redirect_uris":["%s"],"client_name":"c%d"}`, registerRedirect, i))
		if r.status != http.StatusCreated {
			t.Fatalf("registration %d: %d %s", i, r.status, r.body)
		}
		var reply registrationReply
		if err := json.Unmarshal(r.body, &reply); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, reply.ClientID)
		tb.clock.Advance(time.Second)
	}
	// The oldest client has a live code, so the next one goes: the least
	// recently used client with no unexpired code and no live grant.
	code := store.Code{
		Hash: "h1", ClientID: ids[0], Challenge: strings.Repeat("c", 43), Method: "token",
		Expires: tb.clock.Now().Add(5 * time.Minute),
	}
	if _, err := tb.store.IssueCode("alice", code); err != nil {
		t.Fatalf("IssueCode: %v", err)
	}
	r := tb.register(t, `{"redirect_uris":["`+registerRedirect+`"]}`)
	if r.status != http.StatusCreated {
		t.Fatalf("registration at the cap: %d %s", r.status, r.body)
	}
	if _, err := tb.store.GetClient(ids[0]); err != nil {
		t.Errorf("the client with a live code was evicted: %v", err)
	}
	if _, err := tb.store.GetClient(ids[1]); !errors.Is(err, store.ErrUnknownClient) {
		t.Errorf("the least recently used idle client is still there: %v", err)
	}

	// Every remaining client has an unexpired code: nothing can go.
	for i, id := range []string{ids[2], decodeID(t, r)} {
		code := store.Code{
			Hash: fmt.Sprintf("h%d", i+2), ClientID: id, Challenge: strings.Repeat("c", 43), Method: "token",
			Expires: tb.clock.Now().Add(5 * time.Minute),
		}
		if _, err := tb.store.IssueCode("alice", code); err != nil {
			t.Fatalf("IssueCode: %v", err)
		}
	}
	r = tb.register(t, `{"redirect_uris":["`+registerRedirect+`"]}`)
	oauthErrorOf(t, r, http.StatusServiceUnavailable, oauth.CodeTemporarilyUnavailable)
}

func decodeID(t *testing.T, r reply) string {
	t.Helper()
	var reply registrationReply
	if err := json.Unmarshal(r.body, &reply); err != nil {
		t.Fatal(err)
	}
	return reply.ClientID
}

// documentServer serves client metadata documents on loopback. The client id
// of a test is an https URL on client.example; the fetcher of the test maps it
// to this server.
type documentServer struct {
	srv  *httptest.Server
	hits atomic.Int32

	mu      sync.Mutex
	handler http.HandlerFunc
	release chan struct{}
}

func newDocumentServer(t *testing.T) *documentServer {
	t.Helper()
	d := &documentServer{release: make(chan struct{})}
	d.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.hits.Add(1)
		d.mu.Lock()
		h := d.handler
		d.mu.Unlock()
		h(w, r)
	}))
	t.Cleanup(func() {
		close(d.release)
		d.srv.Close()
	})
	return d
}

func (d *documentServer) serve(h http.HandlerFunc) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.handler = h
}

// document is a valid client metadata document for the client id.
func document(id string) map[string]any {
	return map[string]any{
		"client_id": id, "client_name": "Doc Client",
		"redirect_uris": []string{"https://client.example/cb", registerRedirect},
	}
}

// serveDocument answers every request with the document and the headers.
func (d *documentServer) serveDocument(doc func(r *http.Request) map[string]any, cacheControl string) {
	d.serve(func(w http.ResponseWriter, r *http.Request) {
		if cacheControl != "" {
			w.Header().Set("Cache-Control", cacheControl)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc(r))
	})
}

// idFor is the client id of the document at path.
func idFor(path string) string { return "https://client.example" + path }

// docFor is the document of the request: its client id is the URL the broker
// asked for, which the test fetcher rewrote to this server.
func docFor(r *http.Request) map[string]any { return document(idFor(r.URL.Path)) }

// loopbackFetcher fetches the document of a client.example URL from the
// loopback document server, through a real webhook.Client.
type loopbackFetcher struct {
	base   string
	client *webhook.Client
}

func newLoopbackFetcher(t *testing.T, d *documentServer) loopbackFetcher {
	t.Helper()
	policy, err := webhook.ParsePolicy("127.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	return loopbackFetcher{base: d.srv.URL, client: webhook.NewClient(policy, nil)}
}

func (f loopbackFetcher) Get(ctx context.Context, rawURL string, maxBytes int) (*webhook.Response, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	return f.client.Get(ctx, f.base+u.EscapedPath(), maxBytes)
}

// cimdBroker is a broker whose metadata documents come from d.
func cimdBroker(t *testing.T, d *documentServer, opts ...brokerOption) *testBroker {
	t.Helper()
	opts = append([]brokerOption{withOAuth(""), withOption(WithCIMDClient(newLoopbackFetcher(t, d)))}, opts...)
	return newTestBroker(t, opts...)
}

func (tb *testBroker) lookup(t *testing.T, id string) (oauthClient, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	return tb.svc.lookupClient(ctx, id)
}

func wantDocumentError(t *testing.T, err error, reason string) {
	t.Helper()
	var de *documentError
	if !errors.As(err, &de) {
		t.Fatalf("error = %v, want a *documentError", err)
	}
	if de.reason != reason {
		t.Errorf("reason = %q, want %q", de.reason, reason)
	}
	if de.host != "client.example" {
		t.Errorf("host = %q", de.host)
	}
	if want := "the client's metadata document at client.example could not be used: " + reason; de.Error() != want {
		t.Errorf("text = %q, want %q", de.Error(), want)
	}
}

func TestCIMD_Fetch(t *testing.T) {
	d := newDocumentServer(t)
	d.serveDocument(docFor, "")
	tb := cimdBroker(t, d)
	id := idFor("/app.json")

	var gotAccept, gotCookie string
	d.serve(func(w http.ResponseWriter, r *http.Request) {
		gotAccept, gotCookie = r.Header.Get("Accept"), r.Header.Get("Cookie")
		_ = json.NewEncoder(w).Encode(docFor(r))
	})
	c, err := tb.lookup(t, id)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if c.ID != id || c.Name != "Doc Client" || c.DocumentHost != "client.example" || len(c.RedirectURIs) != 2 {
		t.Errorf("client = %+v", c)
	}
	if gotAccept != "application/json" || gotCookie != "" {
		t.Errorf("request: Accept=%q Cookie=%q", gotAccept, gotCookie)
	}
	// Nothing about a CIMD client is stored.
	if _, err := tb.store.GetClient(id); !errors.Is(err, store.ErrUnknownClient) {
		t.Errorf("a metadata client is stored: %v", err)
	}
}

func TestSweep_PrunesTheCIMDCache(t *testing.T) {
	d := newDocumentServer(t)
	d.serveDocument(docFor, "")
	tb := cimdBroker(t, d)
	id := idFor("/swept.json")
	if _, err := tb.lookup(t, id); err != nil {
		t.Fatal(err)
	}
	if err := tb.svc.Sweep(tb.clock.Now()); err != nil {
		t.Fatal(err)
	}
	if !tb.svc.cimd.cache.has(id) {
		t.Fatal("the sweep dropped a fresh document")
	}
	tb.clock.Advance(time.Hour)
	if err := tb.svc.Sweep(tb.clock.Now()); err != nil {
		t.Fatal(err)
	}
	if tb.svc.cimd.cache.has(id) {
		t.Error("the sweep kept a stale document")
	}
}

func TestCIMD_Freshness(t *testing.T) {
	tests := []struct {
		name         string
		cacheControl string
		fresh        time.Duration
	}{
		{"default one hour", "", time.Hour},
		{"max-age clamped up to five minutes", "max-age=60", 5 * time.Minute},
		{"max-age in range", "public, max-age=1800", 30 * time.Minute},
		{"max-age clamped down to a day", "max-age=999999999", 24 * time.Hour},
		{"no-store is five minutes", "no-store", 5 * time.Minute},
		{"no-store beats max-age", "max-age=7200, no-store", 5 * time.Minute},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := newDocumentServer(t)
			d.serveDocument(docFor, tc.cacheControl)
			tb := cimdBroker(t, d)
			id := idFor("/fresh.json")
			for range 2 {
				if _, err := tb.lookup(t, id); err != nil {
					t.Fatal(err)
				}
			}
			if n := d.hits.Load(); n != 1 {
				t.Fatalf("%d fetches for two lookups, want 1", n)
			}
			tb.clock.Advance(tc.fresh - time.Second)
			if _, err := tb.lookup(t, id); err != nil || d.hits.Load() != 1 {
				t.Fatalf("just before expiry: %v, %d fetches", err, d.hits.Load())
			}
			tb.clock.Advance(time.Second)
			if _, err := tb.lookup(t, id); err != nil || d.hits.Load() != 2 {
				t.Fatalf("at expiry: %v, %d fetches, want a refetch", err, d.hits.Load())
			}
		})
	}
}

func TestCIMD_RefetchTakesTheNewDocument(t *testing.T) {
	d := newDocumentServer(t)
	name := "First"
	d.serve(func(w http.ResponseWriter, r *http.Request) {
		doc := docFor(r)
		doc["client_name"] = name
		_ = json.NewEncoder(w).Encode(doc)
	})
	tb := cimdBroker(t, d)
	id := idFor("/rename.json")
	if c, _ := tb.lookup(t, id); c.Name != "First" {
		t.Fatalf("name = %q", c.Name)
	}
	name = "Second"
	if c, _ := tb.lookup(t, id); c.Name != "First" {
		t.Errorf("a fresh document was fetched again: %q", c.Name)
	}
	tb.clock.Advance(time.Hour)
	if c, _ := tb.lookup(t, id); c.Name != "Second" {
		t.Errorf("after expiry the name is %q", c.Name)
	}
}

func TestCIMD_Refusals(t *testing.T) {
	marker := "SECRET-MARKER"
	tests := []struct {
		name   string
		handle http.HandlerFunc
		reason string
	}{
		{"client_id mismatch by one byte", func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(document(idFor(r.URL.Path) + "x"))
		}, oauth.ErrDocumentClientID.Error()},
		{"redirect", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/elsewhere", http.StatusFound) }, "redirect not followed"},
		{"not found", func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) }, "status 404"},
		{"no content", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }, "unexpected answer"},
		{"server error", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }, "status 500"},
		{"over 16 KiB", func(w http.ResponseWriter, r *http.Request) {
			doc := docFor(r)
			doc["pad"] = strings.Repeat("a", oauth.MaxDocumentBytes)
			_ = json.NewEncoder(w).Encode(doc)
		}, "response too large"},
		{"invalid json", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{"client_id": `+marker) }, oauth.ErrDocumentSyntax.Error()},
		{"not an object", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `["`+marker+`"]`) }, oauth.ErrDocumentSyntax.Error()},
		{"name with a bidi override", func(w http.ResponseWriter, r *http.Request) {
			doc := docFor(r)
			doc["client_name"] = marker + "\u202e"
			_ = json.NewEncoder(w).Encode(doc)
		}, oauth.ErrDocumentName.Error()},
		{"private_key_jwt", func(w http.ResponseWriter, r *http.Request) {
			doc := docFor(r)
			doc["token_endpoint_auth_method"] = "private_key_jwt"
			_ = json.NewEncoder(w).Encode(doc)
		}, oauth.ErrDocumentAuthMethod.Error()},
		{"bad redirect uri", func(w http.ResponseWriter, r *http.Request) {
			doc := docFor(r)
			doc["redirect_uris"] = []string{"javascript:" + marker}
			_ = json.NewEncoder(w).Encode(doc)
		}, oauth.ErrDocumentRedirects.Error()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := newDocumentServer(t)
			d.serve(tc.handle)
			tb := cimdBroker(t, d)
			_, err := tb.lookup(t, idFor("/bad.json"))
			wantDocumentError(t, err, tc.reason)
			if strings.Contains(err.Error(), marker) {
				t.Errorf("the error carries the document: %v", err)
			}
			// A failure is not cached: the next lookup asks again.
			_, _ = tb.lookup(t, idFor("/bad.json"))
			if n := d.hits.Load(); n != 2 {
				t.Errorf("%d fetches for two failed lookups, want 2", n)
			}
		})
	}
}

func TestCIMD_SlowServer(t *testing.T) {
	d := newDocumentServer(t)
	d.serve(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-d.release:
		case <-r.Context().Done():
		}
	})
	tb := cimdBroker(t, d, withOption(func(s *Service) { s.cimd.timeout = 50 * time.Millisecond }))
	_, err := tb.lookup(t, idFor("/slow.json"))
	wantDocumentError(t, err, "timeout")
}

func TestCIMD_CacheEvictsTheLeastRecentlyUsed(t *testing.T) {
	d := newDocumentServer(t)
	d.serveDocument(docFor, "")
	tb := cimdBroker(t, d)
	path := func(i int) string { return "/c/" + strconv.Itoa(i) }
	for i := range maxCIMDDocuments {
		// The fetch limit refills with the clock: one fetch in two seconds
		// stays inside it.
		tb.clock.Advance(2 * time.Second)
		if _, err := tb.lookup(t, idFor(path(i))); err != nil {
			t.Fatalf("lookup %d: %v", i, err)
		}
	}
	// Document 0 is the oldest. Reading it makes document 1 the oldest.
	if _, err := tb.lookup(t, idFor(path(0))); err != nil {
		t.Fatal(err)
	}
	hits := d.hits.Load()
	tb.clock.Advance(2 * time.Second)
	if _, err := tb.lookup(t, idFor(path(maxCIMDDocuments))); err != nil {
		t.Fatal(err)
	}
	if tb.svc.cimd.cache.has(idFor(path(1))) {
		t.Error("the least recently used document is still cached")
	}
	for _, i := range []int{0, 2, maxCIMDDocuments} {
		if !tb.svc.cimd.cache.has(idFor(path(i))) {
			t.Errorf("document %d was evicted", i)
		}
	}
	if d.hits.Load() != hits+1 {
		t.Errorf("fetches = %d, want %d", d.hits.Load(), hits+1)
	}
	if n := len(tb.svc.cimd.cache.entries); n != maxCIMDDocuments {
		t.Errorf("%d documents cached, want %d", n, maxCIMDDocuments)
	}
}

func TestCIMD_FetchLimit(t *testing.T) {
	d := newDocumentServer(t)
	d.serveDocument(docFor, "")
	tb := cimdBroker(t, d)
	for i := range cimdFetchLimit {
		if _, err := tb.lookup(t, idFor("/l/"+strconv.Itoa(i))); err != nil {
			t.Fatalf("lookup %d: %v", i, err)
		}
	}
	if _, err := tb.lookup(t, idFor("/l/over")); !errors.Is(err, errClientBusy) {
		t.Fatalf("over the limit: %v, want errClientBusy", err)
	}
	// A cached document costs nothing, even with the limit used up.
	if _, err := tb.lookup(t, idFor("/l/0")); err != nil {
		t.Errorf("cached lookup at the limit: %v", err)
	}
	tb.clock.Advance(2 * time.Second)
	if _, err := tb.lookup(t, idFor("/l/over")); err != nil {
		t.Errorf("after the wait: %v", err)
	}
}

func TestCIMD_Off(t *testing.T) {
	d := newDocumentServer(t)
	d.serveDocument(docFor, "")
	tb := cimdBroker(t, d, withConfig(func(c *Config) { c.DisableOAuthCIMD = true }))
	if _, err := tb.lookup(t, idFor("/app.json")); !errors.Is(err, errClientUnknown) {
		t.Errorf("lookup with CIMD off: %v, want errClientUnknown", err)
	}
	if n := d.hits.Load(); n != 0 {
		t.Errorf("%d fetches with CIMD off", n)
	}
}

func TestLookupClient_Registered(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	r := tb.register(t, `{"redirect_uris":["`+registerRedirect+`"],"client_name":"Reg","application_type":"native"}`)
	id := decodeID(t, r)
	c, err := tb.lookup(t, id)
	if err != nil {
		t.Fatal(err)
	}
	if c.ID != id || c.Name != "Reg" || c.DocumentHost != "" || len(c.RedirectURIs) != 1 {
		t.Errorf("client = %+v", c)
	}
	for _, unknown := range []string{"", "pbcl_unknown", "http://client.example/app.json", "https://client.example:8443/app.json", "https://client.example/a/../b", "https://client.example"} {
		if _, err := tb.lookup(t, unknown); !errors.Is(err, errClientUnknown) {
			t.Errorf("lookup(%q) = %v, want errClientUnknown", unknown, err)
		}
	}
}

// mapResolver resolves host names to the addresses a test chose.
type mapResolver map[string][]string

func (m mapResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	list, ok := m[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	var out []netip.Addr
	for _, s := range list {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, nil
}

// TestCIMD_DefaultClientRefusesNonPublicAddresses: the client the broker
// builds for itself dials public addresses only, whatever a name resolves to.
func TestCIMD_DefaultClientRefusesNonPublicAddresses(t *testing.T) {
	d := newDocumentServer(t)
	d.serveDocument(docFor, "")
	tb := newTestBroker(t, withOAuth(""), withOption(WithWebhookResolver(mapResolver{
		"client.example": {"10.0.0.1"},
		"loop.example":   {"127.0.0.1"},
		"mixed.example":  {"10.0.0.1", "127.0.0.1"},
	})))
	for _, id := range []string{
		"https://client.example/app.json",
		"https://loop.example/app.json",
		"https://mixed.example/app.json",
		"https://127.0.0.1/app.json",
		"https://10.0.0.1/app.json",
	} {
		_, err := tb.lookup(t, id)
		var de *documentError
		if !errors.As(err, &de) || de.reason != "destination not allowed" {
			t.Errorf("lookup(%s) = %v, want destination not allowed", id, err)
		}
	}
	if n := d.hits.Load(); n != 0 {
		t.Errorf("the document server was reached %d times", n)
	}
}

// TestDocumentCache_KeepsNoPartOfTheRequest: the cache keys a document by
// the client id of the authorization request, which is a substring of its
// query, and keeps a copy of it.
func TestDocumentCache_KeepsNoPartOfTheRequest(t *testing.T) {
	raw := "client_id=https://client.example/meta.json&ignored=" + strings.Repeat("x", 1<<20)
	id := raw[len("client_id="):strings.IndexByte(raw, '&')]
	if !within(id, raw) {
		t.Fatal("the id is not a substring of the query: the test proves nothing")
	}
	var c documentCache
	c.put(id, oauth.ClientDocument{ClientID: "https://client.example/meta.json"}, pendingStart.Add(time.Hour))
	if _, ok := c.get(id, pendingStart); !ok {
		t.Fatal("the document is not cached")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, el := range c.entries {
		if within(key, raw) || within(el.Value.(*cachedDocument).id, raw) {
			t.Errorf("the cache keeps %q in the memory of the request", key)
		}
	}
}
