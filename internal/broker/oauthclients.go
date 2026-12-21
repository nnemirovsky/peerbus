package broker

import (
	"container/list"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nnemirovsky/peerbus/internal/oauth"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/webhook"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

const (
	// maxDCRClients is how many clients the registration endpoint keeps:
	// at the cap a registration evicts the least recently used idle one.
	maxDCRClients = 1000
	// clientIDPrefix starts the id of a client registered by DCR; the rest
	// is 16 random bytes in base64url (22 characters).
	clientIDPrefix = "pbcl_"
	clientIDBytes  = 16
	// maxCIMDDocuments is the size of the in-memory cache of client metadata
	// documents.
	maxCIMDDocuments = 256
	// cimdFetchTimeout bounds the fetch of one client metadata document.
	cimdFetchTimeout = 5 * time.Second
)

// DocumentFetcher fetches a client metadata document: a GET of rawURL that
// reads at most maxBytes of the answer and follows no redirect. *webhook.Client
// is the one the broker uses; a test injects another with WithCIMDClient.
type DocumentFetcher interface {
	Get(ctx context.Context, rawURL string, maxBytes int) (*webhook.Response, error)
}

// The reasons a client cannot be used. errClientUnknown is a client id that
// names nobody (a registration that was evicted or never made, or a metadata
// document client with the feature off). errClientBusy is a fetch the
// broker-wide limit refused.
var (
	errClientUnknown = errors.New("oauth: unknown client")
	errClientBusy    = errors.New("oauth: too many client metadata fetches")
)

// documentError is a client metadata document that could not be used. host is
// the host that publishes it and reason a fixed phrase (webhook.ErrorClass or
// an oauth.ErrDocument* text): never anything of the document.
type documentError struct {
	host   string
	reason string
}

func (e *documentError) Error() string {
	return "the client's metadata document at " + e.host + " could not be used: " + e.reason
}

// oauthClient is a client of the facade as the authorize page uses it: a
// registered one (DCR) or a metadata document one (CIMD).
type oauthClient struct {
	ID              string
	Name            string
	RedirectURIs    []string
	ApplicationType string
	// DocumentHost is the host that publishes the metadata document of a CIMD
	// client, and is empty for a registered one.
	DocumentHost string
}

// cimdClients is the machinery behind client metadata documents: the client
// that fetches them, the fetch limit and the cache.
type cimdClients struct {
	fetcher DocumentFetcher
	timeout time.Duration
	fetches *bucket
	cache   documentCache
}

// init finishes a cimdClients once the options have run: the default fetcher
// dials public addresses only.
func (c *cimdClients) init(now time.Time, resolver webhook.Resolver) {
	if c.fetcher == nil {
		c.fetcher = webhook.NewClient(webhook.PublicOnly(), resolver)
	}
	if c.timeout <= 0 {
		c.timeout = cimdFetchTimeout
	}
	c.fetches = newBucket(cimdFetchLimit, cimdFetchWindow, now)
}

// documentCache is the least recently used cache of parsed client metadata
// documents, in memory only: a restart fetches them again.
type documentCache struct {
	mu      sync.Mutex
	entries map[string]*list.Element
	order   *list.List
}

type cachedDocument struct {
	id    string
	doc   oauth.ClientDocument
	fresh time.Time
}

// get returns the document of id while it is fresh at now, and makes it the
// most recently used. A stale one is left for put to replace.
func (c *documentCache) get(id string, now time.Time) (oauth.ClientDocument, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.entries[id]
	if !ok {
		return oauth.ClientDocument{}, false
	}
	entry := el.Value.(*cachedDocument)
	if !now.Before(entry.fresh) {
		return oauth.ClientDocument{}, false
	}
	c.order.MoveToFront(el)
	return entry.doc, true
}

// put stores the document of id, fresh until fresh, and drops the least
// recently used one past the cap.
func (c *documentCache) put(id string, doc oauth.ClientDocument, fresh time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries, c.order = make(map[string]*list.Element), list.New()
	}
	if el, ok := c.entries[id]; ok {
		el.Value = &cachedDocument{id: id, doc: doc, fresh: fresh}
		c.order.MoveToFront(el)
		return
	}
	c.entries[id] = c.order.PushFront(&cachedDocument{id: id, doc: doc, fresh: fresh})
	for c.order.Len() > maxCIMDDocuments {
		oldest := c.order.Back()
		delete(c.entries, oldest.Value.(*cachedDocument).id)
		c.order.Remove(oldest)
	}
}

// prune drops the documents that are not fresh at now. A stale document is
// only ever replaced by a fetch, so without this a client nobody opens again
// would keep its entry until the cap pushes it out.
func (c *documentCache) prune(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.order == nil {
		return
	}
	for el := c.order.Back(); el != nil; {
		prev := el.Prev()
		if entry := el.Value.(*cachedDocument); !now.Before(entry.fresh) {
			delete(c.entries, entry.id)
			c.order.Remove(el)
		}
		el = prev
	}
}

// has reports whether a document of id is cached, fresh or not.
func (c *documentCache) has(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.entries[id]
	return ok
}

// lookupClient finds the client named by an authorization request: a client
// id that is a metadata document URL is fetched (or read from the cache), any
// other is looked up among the registered clients. It returns
// errClientUnknown, errClientBusy or a *documentError, or an error of the
// store. It holds nothing while it fetches.
func (s *Service) lookupClient(ctx context.Context, id string) (oauthClient, error) {
	if oauth.ValidCIMDClientID(id) {
		if s.cfg.DisableOAuthCIMD {
			return oauthClient{}, errClientUnknown
		}
		return s.lookupDocument(ctx, id)
	}
	c, err := s.store.GetClient(id)
	if errors.Is(err, store.ErrUnknownClient) {
		return oauthClient{}, errClientUnknown
	}
	if err != nil {
		return oauthClient{}, err
	}
	return oauthClient{ID: c.ID, Name: c.Name, RedirectURIs: c.RedirectURIs, ApplicationType: c.ApplicationType}, nil
}

// lookupDocument returns the client a metadata document at id describes.
func (s *Service) lookupDocument(ctx context.Context, id string) (oauthClient, error) {
	u, err := url.Parse(id)
	if err != nil {
		return oauthClient{}, errClientUnknown
	}
	host := u.Hostname()
	client := func(doc oauth.ClientDocument) oauthClient {
		return oauthClient{ID: doc.ClientID, Name: doc.ClientName, RedirectURIs: doc.RedirectURIs, DocumentHost: host}
	}
	now := s.now()
	if doc, ok := s.cimd.cache.get(id, now); ok {
		return client(doc), nil
	}
	if ok, _ := s.cimd.fetches.take(now); !ok {
		return oauthClient{}, errClientBusy
	}
	fetchCtx, cancel := context.WithTimeout(ctx, s.cimd.timeout)
	defer cancel()
	resp, err := s.cimd.fetcher.Get(fetchCtx, id, oauth.MaxDocumentBytes)
	if err != nil {
		return oauthClient{}, &documentError{host: host, reason: webhook.ErrorClass(err, 0)}
	}
	if resp.Status != http.StatusOK {
		reason := webhook.ErrorClass(nil, resp.Status)
		if reason == "" {
			reason = "unexpected answer"
		}
		return oauthClient{}, &documentError{host: host, reason: reason}
	}
	doc, err := oauth.ParseClientDocument(id, resp.Body)
	if err != nil {
		return oauthClient{}, &documentError{host: host, reason: err.Error()}
	}
	lifetime := oauth.CacheLifetime(strings.Join(resp.Header.Values("Cache-Control"), ", "))
	s.cimd.cache.put(id, doc, s.now().Add(lifetime))
	return client(doc), nil
}

// registrationReply is the answer of a successful registration (RFC 7591
// section 3.2.1). The broker has public clients only: no secret, and no
// registration access token, because there is no management API.
type registrationReply struct {
	ClientID                string   `json:"client_id"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at"`
	ClientName              string   `json:"client_name,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	ApplicationType         string   `json:"application_type,omitempty"`
}

// newClientID returns the id of a new registered client.
func newClientID() (string, error) {
	raw := make([]byte, clientIDBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return clientIDPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// writeOAuthError writes an error of the OAuth shape (RFC 6749 section 5.2):
// the status of the error, a JSON body of its code and description, and, for
// a rate limit, how long to wait. Nothing in it is an input.
func (a *api) writeOAuthError(w http.ResponseWriter, e *oauth.Error, retryAfter time.Duration) {
	if retryAfter > 0 || e.Status == http.StatusTooManyRequests {
		secs := int((retryAfter + time.Second - 1) / time.Second)
		w.Header().Set("Retry-After", strconv.Itoa(max(secs, 1)))
	}
	a.writeJSON(w, e.Status, e)
}

// allowOAuthMethod is allowMethod for an endpoint of the facade: the refusal
// is an OAuth error, not a wire one.
func (a *api) allowOAuthMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method {
		return true
	}
	w.Header().Set("Allow", method)
	e := oauth.NewError(oauth.CodeInvalidRequest, "this path takes "+method)
	e.Status = http.StatusMethodNotAllowed
	a.writeOAuthError(w, e, 0)
	return false
}

// serveRegister answers POST /oauth/register: dynamic client registration for
// public clients (RFC 7591). The client is stored by the id the broker makes
// up, and nothing the client chose beyond the members the parser reads is
// stored or echoed.
func (a *api) serveRegister(w http.ResponseWriter, r *http.Request) {
	if !a.allowOAuthMethod(w, r, http.MethodPost) {
		return
	}
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != wire.ContentTypeJSON {
		a.writeOAuthError(w, oauth.NewError(oauth.CodeInvalidRequest, "the Content-Type must be "+wire.ContentTypeJSON), 0)
		return
	}
	s := a.s
	if ok, retry := s.registrations.take(s.now()); !ok {
		a.writeOAuthError(w, oauth.NewError(oauth.CodeTemporarilyUnavailable, "too many registrations: try again later"), retry)
		return
	}
	// One byte more than the limit, so an over-long body reaches the parser
	// and is refused there, as invalid_client_metadata and not as a 413.
	limit := oauth.MaxRegistrationBytes + 1
	body, err := a.readBody(w, r, limit)
	if err != nil {
		a.writeOAuthError(w, oauth.NewError(oauth.CodeInvalidClientMetadata, "the registration request could not be read"), 0)
		return
	}
	reg, oerr := oauth.ParseRegistration(body)
	if oerr != nil {
		a.writeOAuthError(w, oerr, 0)
		return
	}
	id, err := newClientID()
	if err != nil {
		s.log.Error("oauth registration failed", "err", err)
		a.writeOAuthError(w, oauth.NewError(oauth.CodeServerError, "the registration failed"), 0)
		return
	}
	stored, err := s.store.RegisterClient(store.Client{
		ID: id, Name: reg.ClientName, RedirectURIs: reg.RedirectURIs, ApplicationType: reg.ApplicationType,
	}, s.maxClients)
	switch {
	case errors.Is(err, store.ErrClientLimit):
		e := oauth.NewError(oauth.CodeTemporarilyUnavailable, "the broker holds too many clients in use: try again later")
		e.Status = http.StatusServiceUnavailable
		a.writeOAuthError(w, e, 0)
		return
	case err != nil:
		s.log.Error("oauth registration failed", "err", err)
		a.writeOAuthError(w, oauth.NewError(oauth.CodeServerError, "the registration failed"), 0)
		return
	}
	s.log.Info("oauth client registered", "client_id", stored.ID)
	a.writeJSON(w, http.StatusCreated, registrationReply{
		ClientID:                stored.ID,
		ClientIDIssuedAt:        stored.Created.Unix(),
		ClientName:              stored.Name,
		RedirectURIs:            stored.RedirectURIs,
		GrantTypes:              reg.GrantTypes,
		ResponseTypes:           []string{oauth.ResponseTypeCode},
		TokenEndpointAuthMethod: "none",
		ApplicationType:         stored.ApplicationType,
	})
}
