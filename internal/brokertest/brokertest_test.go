package brokertest_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/audit"
	"github.com/nnemirovsky/peerbus/internal/broker"
	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/identity/oidcfake"
	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

// timeout bounds every request and every wait of these tests.
const timeout = 20 * time.Second

// call posts a request to the broker and decodes the reply of a call that
// has to succeed.
func call[T any](t *testing.T, b *brokertest.Broker, path, token string, request any) T {
	t.Helper()
	status, body := post(t, b, path, token, request)
	if status != http.StatusOK {
		t.Fatalf("POST %s: status %d: %s", path, status, body)
	}
	var v T
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatalf("POST %s: decode %s: %v", path, body, err)
	}
	return v
}

// post posts a request to the broker and returns the status and the body of
// the reply.
func post(t *testing.T, b *brokertest.Broker, path, token string, request any) (int, []byte) {
	t.Helper()
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.URL()+path, bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("POST %s: read the reply: %v", path, err)
	}
	return resp.StatusCode, body
}

// errorCode returns the code of an error reply.
func errorCode(t *testing.T, body []byte) string {
	t.Helper()
	var reply wire.ErrorReply
	if err := json.Unmarshal(body, &reply); err != nil || reply.Error == nil {
		t.Fatalf("no error reply: %s", body)
	}
	return reply.Error.Code
}

// eventStream is the lines of an open event stream.
type eventStream struct {
	lines *bufio.Reader
	// detach ends the stream from the client side.
	detach func()
}

// attach opens the event stream of a session. The stream ends with the test
// at the latest, and a read from it fails after the timeout.
func attach(t *testing.T, b *brokertest.Broker, token, session string) *eventStream {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	t.Cleanup(cancel)
	target := b.URL() + wire.PathStream + "?" + wire.StreamSessionParam + "=" + url.QueryEscape(session)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET stream: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET stream: status %d", resp.StatusCode)
	}
	return &eventStream{lines: bufio.NewReader(resp.Body), detach: func() {
		cancel()
		_ = resp.Body.Close()
	}}
}

// until reads the stream up to the first line that starts with prefix and
// returns that line. ok is false when the stream ended before such a line.
func (s *eventStream) until(prefix string) (line string, ok bool) {
	for {
		line, err := s.lines.ReadString('\n')
		if err != nil {
			return "", false
		}
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSuffix(line, "\n"), true
		}
	}
}

// mustReach reads the stream up to the first line that starts with prefix.
func (s *eventStream) mustReach(t *testing.T, prefix string) string {
	t.Helper()
	line, ok := s.until(prefix)
	if !ok {
		t.Fatalf("the stream ended before a line that starts with %q", prefix)
	}
	return line
}

// TestStatic: without options the broker runs the static provider with the
// logins alice and bob, and answers them over HTTP.
func TestStatic(t *testing.T) {
	b := brokertest.New(t)
	if b.GitHub() != nil {
		t.Error("a static broker has a fake GitHub")
	}
	resp, err := http.Get(b.URL() + wire.PathInfo)
	if err != nil {
		t.Fatalf("GET info: %v", err)
	}
	var info wire.InfoReply
	err = json.NewDecoder(resp.Body).Decode(&info)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("decode info: %v", err)
	}
	if info.Auth.Provider != identity.ProviderStatic || info.Auth.DeviceFlow || info.KeepaliveSeconds != 1 {
		t.Errorf("info = %+v, want the static provider and a keep-alive below a second", info)
	}

	for _, login := range []string{"alice", "bob"} {
		who := call[wire.WhoAmIReply](t, b, wire.PathWhoAmI, b.Token(login), wire.Empty{})
		if who.Login != login || who.Provider != identity.ProviderStatic {
			t.Errorf("whoami of %s = %+v", login, who)
		}
	}
	if b.Token("alice") == b.Token("bob") || b.Token("Alice") != b.Token("alice") {
		t.Error("the tokens are not one per login, whatever its case")
	}
	if status, body := post(t, b, wire.PathWhoAmI, "no-such-token", wire.Empty{}); status != http.StatusUnauthorized {
		t.Errorf("whoami with an unknown token = %d %s, want 401", status, body)
	}
	if !strings.Contains(b.Logs(), "broker listening") {
		t.Errorf("the log of the broker is not kept:\n%s", b.Logs())
	}
}

// TestWithLogins: the logins of a static broker are the test's choice.
func TestWithLogins(t *testing.T) {
	b := brokertest.New(t, brokertest.WithLogins("carol"))
	if who := call[wire.WhoAmIReply](t, b, wire.PathWhoAmI, b.Token("carol"), wire.Empty{}); who.Login != "carol" {
		t.Errorf("whoami = %+v", who)
	}
	if _, err := b.Store().GetIdentity("alice"); err == nil {
		t.Error("the default login alice exists next to the chosen ones")
	}
}

// TestGitHub: with WithGitHub the broker signs users of the fake GitHub in,
// and Token does that for the test.
func TestGitHub(t *testing.T) {
	b := brokertest.New(t, brokertest.WithGitHub(identity.Policy{AllowedOrgs: []string{"example-org"}}))
	b.GitHub().AddUser("alice", 1001, "example-org")
	b.GitHub().AddUser("bob", 2002)

	token := b.Token("alice")
	who := call[wire.WhoAmIReply](t, b, wire.PathWhoAmI, token, wire.Empty{})
	if who.Login != "alice" || who.Provider != identity.ProviderGitHub || who.Via != "org:example-org" {
		t.Errorf("whoami = %+v", who)
	}
	if again := b.Token("alice"); again != token {
		t.Error("a second Token call signed the login in again")
	}

	// The device flow works over HTTP as well, and the policy is in force.
	start := call[wire.DeviceStartReply](t, b, wire.PathDeviceStart, "", wire.Empty{})
	b.GitHub().Approve(start.UserCode, "bob")
	status, body := post(t, b, wire.PathDevicePoll, "", wire.DevicePollRequest{Handle: start.Handle})
	if status != http.StatusForbidden || errorCode(t, body) != wire.CodeNotAllowed {
		t.Errorf("login of a user outside the org = %d %s, want not_allowed", status, body)
	}
}

// TestOIDC: with WithOIDC the broker signs the accounts of the fake issuer in,
// Token does that for the test, the issuer and the stored tokens survive a
// restart, and the policy is in force.
func TestOIDC(t *testing.T) {
	b := brokertest.New(t, brokertest.WithOIDC(identity.OIDCPolicy{AllowedGroups: []string{"eng"}}))
	if b.OIDC() == nil || b.GitHub() != nil {
		t.Fatalf("OIDC() = %v, GitHub() = %v", b.OIDC(), b.GitHub())
	}
	b.OIDC().AddUser("sub-carol", oidcfake.Claims{"preferred_username": "carol", "groups": []string{"sales"}})

	token := b.Token("alice")
	who := call[wire.WhoAmIReply](t, b, wire.PathWhoAmI, token, wire.Empty{})
	if who.Login != "alice" || who.Provider != identity.ProviderOIDC || who.Via != "group:eng" {
		t.Errorf("whoami = %+v", who)
	}
	if again := b.Token("alice"); again != token {
		t.Error("a second Token call signed the login in again")
	}
	resp, err := http.Get(b.URL() + wire.PathInfo)
	if err != nil {
		t.Fatalf("GET info: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var info wire.InfoReply
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		t.Fatalf("decode info: %v", err)
	}
	if info.Auth.Provider != identity.ProviderOIDC || !info.Auth.DeviceFlow || info.Auth.BrowserLogin {
		t.Errorf("info auth = %+v", info.Auth)
	}

	start := call[wire.DeviceStartReply](t, b, wire.PathDeviceStart, "", wire.Empty{})
	b.OIDC().ApproveDevice(start.UserCode, "sub-carol")
	status, body := post(t, b, wire.PathDevicePoll, "", wire.DevicePollRequest{Handle: start.Handle})
	if status != http.StatusForbidden || errorCode(t, body) != wire.CodeNotAllowed {
		t.Errorf("login of an account outside the groups = %d %s, want not_allowed", status, body)
	}

	issuer := b.OIDC().URL()
	b.Restart()
	if b.OIDC().URL() != issuer {
		t.Error("the issuer changed with the restart")
	}
	if who := call[wire.WhoAmIReply](t, b, wire.PathWhoAmI, token, wire.Empty{}); who.Login != "alice" {
		t.Errorf("whoami after the restart = %+v", who)
	}
}

// TestRestart: a restart ends the streams and keeps the address, the tokens
// and everything in the store.
func TestRestart(t *testing.T) {
	b := brokertest.New(t)
	alice, bob := b.Token("alice"), b.Token("bob")
	call[wire.SessionEnsureReply](t, b, wire.PathSessionEnsure, alice, wire.SessionEnsureRequest{Session: "laptop"})
	call[wire.SessionEnsureReply](t, b, wire.PathSessionEnsure, bob, wire.SessionEnsureRequest{Session: "desk"})
	sent := call[wire.SendReply](t, b, wire.PathSend, bob, wire.SendRequest{
		Session: "desk",
		Message: &wire.SendMessage{Kind: wire.KindDirect, To: "alice/laptop", Body: json.RawMessage(`{"text":"before the restart"}`)},
	})
	stream := attach(t, b, alice, "laptop")
	stream.mustReach(t, "event: "+wire.EventCaughtUp)
	address, st, svc := b.URL(), b.Store(), b.Service()

	b.Restart()
	if _, ok := stream.until("event: "); ok {
		t.Error("the stream of the old server got another event, want its end")
	}
	if b.URL() != address || b.Store() != st {
		t.Error("the restart changed the address or the store")
	}
	if b.Service() == svc {
		t.Error("the restart kept the service, want a new one")
	}
	pulled := call[wire.PullReply](t, b, wire.PathPull, alice, wire.PullRequest{Session: "laptop"})
	if len(pulled.Messages) != 1 || pulled.Messages[0].ID != sent.ID {
		t.Errorf("pull after the restart = %+v, want the message %s", pulled.Messages, sent.ID)
	}
	// The new server takes streams, and the audit chain is still one chain.
	again := attach(t, b, alice, "laptop")
	again.mustReach(t, "event: "+wire.EventMessage)
	if line := again.mustReach(t, "data: "); !strings.Contains(line, sent.ID) {
		t.Errorf("first record of the new stream = %s, want the message %s", line, sent.ID)
	}
	if brk, err := audit.Verify(b.Store()); err != nil || brk != nil {
		t.Errorf("audit chain after the restart: break %v, err %v", brk, err)
	}
}

// TestClockAndBackground: the clock stands still until the test moves it,
// and the background work of the broker runs on short intervals: a
// keep-alive arrives soon, and a session that expires on the test's clock is
// swept.
func TestClockAndBackground(t *testing.T) {
	b := brokertest.New(t, brokertest.WithConfig(func(c *broker.Config) { c.SessionTTL = time.Hour }),
		brokertest.WithKeepAlive(time.Hour), brokertest.WithSweepInterval(5*time.Millisecond))
	start := b.Now()
	alice := b.Token("alice")
	created := call[wire.SessionEnsureReply](t, b, wire.PathSessionEnsure, alice, wire.SessionEnsureRequest{Session: "laptop"})
	if !created.Session.CreatedAt.Equal(start) || !b.Now().Equal(start) {
		t.Errorf("the session was created at %s and the clock reads %s, want both at %s",
			created.Session.CreatedAt, b.Now(), start)
	}
	stream := attach(t, b, alice, "laptop")
	stream.mustReach(t, "event: "+wire.EventCaughtUp)

	b.Advance(2 * time.Hour)
	if got := b.Now().Sub(start); got != 2*time.Hour {
		t.Errorf("the clock moved by %s, want 2h", got)
	}
	// With a keep-alive an hour away nothing touches the session, so the
	// next sweep deletes it and ends its stream.
	stream.mustReach(t, "event: "+wire.EventError)
	if line := stream.mustReach(t, "data: "); !strings.Contains(line, wire.CodeUnknownSession) {
		t.Errorf("error event = %s, want unknown_session", line)
	}
}

// TestKeepAlive: the default keep-alive is short enough to wait for.
func TestKeepAlive(t *testing.T) {
	b := brokertest.New(t)
	alice := b.Token("alice")
	call[wire.SessionEnsureReply](t, b, wire.PathSessionEnsure, alice, wire.SessionEnsureRequest{Session: "laptop"})
	stream := attach(t, b, alice, "laptop")
	stream.mustReach(t, ": ping")
}

// TestWithPageBytes: with a small byte budget a pull ends early and says
// that more is left, and a client that follows "more" reads everything once.
func TestWithPageBytes(t *testing.T) {
	const messages = 3
	b := brokertest.New(t, brokertest.WithPageBytes(1000))
	alice, bob := b.Token("alice"), b.Token("bob")
	call[wire.SessionEnsureReply](t, b, wire.PathSessionEnsure, alice, wire.SessionEnsureRequest{Session: "laptop"})
	call[wire.SessionEnsureReply](t, b, wire.PathSessionEnsure, bob, wire.SessionEnsureRequest{Session: "desk"})
	text, err := json.Marshal(map[string]string{"text": strings.Repeat("x", 400)})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var want []string
	for range messages {
		sent := call[wire.SendReply](t, b, wire.PathSend, bob, wire.SendRequest{
			Session: "desk",
			Message: &wire.SendMessage{Kind: wire.KindDirect, To: "alice/laptop", Body: text},
		})
		want = append(want, sent.ID)
	}

	var got []string
	req := wire.PullRequest{Session: "laptop", Limit: 100}
	for page := 0; ; page++ {
		if page > messages {
			t.Fatalf("paging does not end: %d pages for %d messages", page, messages)
		}
		pulled := call[wire.PullReply](t, b, wire.PathPull, alice, req)
		if len(pulled.Messages) == 0 || len(pulled.Messages) == messages {
			t.Fatalf("page %d holds %d records, want some and not all of them", page, len(pulled.Messages))
		}
		for _, msg := range pulled.Messages {
			got = append(got, msg.ID)
			req.After = []wire.PullFloor{{Log: msg.Log, Seq: msg.Seq}}
		}
		if !pulled.More {
			break
		}
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("paged = %v, want every message once, in order: %v", got, want)
	}
}

// TestWithConfig: the limits of the broker are the test's to set, and the
// org token reaches the GitHub provider.
func TestWithConfig(t *testing.T) {
	const orgToken = "org-token-for-the-membership-re-check"
	b := brokertest.New(t, brokertest.WithGitHub(identity.Policy{AllowedOrgs: []string{"example-org"}}),
		brokertest.WithConfig(func(c *broker.Config) {
			c.MaxMessageBytes = 4096
			c.GitHubOrgToken = orgToken
		}))
	resp, err := http.Get(b.URL() + wire.PathInfo)
	if err != nil {
		t.Fatalf("GET info: %v", err)
	}
	var info wire.InfoReply
	err = json.NewDecoder(resp.Body).Decode(&info)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("decode info: %v", err)
	}
	if info.Limits.MaxMessageBytes != 4096 || !info.Auth.DeviceFlow {
		t.Errorf("info = %+v, want the configured limit and a device flow", info)
	}

	b.GitHub().SetOrgToken(orgToken, true)
	b.GitHub().AddUser("bob", 2002, "example-org")
	bob := b.Token("bob")
	b.GitHub().RemoveFromOrg("bob", "example-org")
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := b.Service().RecheckMembership(ctx); err != nil {
		t.Fatalf("RecheckMembership: %v", err)
	}
	if status, body := post(t, b, wire.PathWhoAmI, bob, wire.Empty{}); status != http.StatusUnauthorized {
		t.Errorf("whoami after bob left the org = %d %s, want 401", status, body)
	}
}

// TestClose: Close stops the server; a second Close is harmless.
func TestClose(t *testing.T) {
	b := brokertest.New(t)
	address := b.URL()
	b.Close()
	b.Close()
	http.DefaultClient.CloseIdleConnections()
	if resp, err := http.Get(address + wire.PathInfo); err == nil {
		_ = resp.Body.Close()
		t.Error("the broker still answers after Close")
	}
	if _, err := b.Store().GetIdentity("alice"); err == nil {
		t.Error("the store is still open after Close")
	}
}

// testKey returns a fresh ed25519 public key.
func testKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	return key
}

// TestKeys: a GitHub broker finds keys at the fake GitHub, on the clock of
// the test and never at the real one, and a static broker reads the keys it
// was given. Both report their signing info.
func TestKeys(t *testing.T) {
	t.Run("github", func(t *testing.T) {
		b := brokertest.New(t, brokertest.WithGitHub(identity.Policy{AllowedUsers: []string{"alice"}}),
			brokertest.WithConfig(func(c *broker.Config) { c.RequireSigned = true }))
		key := testKey(t)
		b.GitHub().AddUser("alice", 1001)
		b.GitHub().AddSigningKey("alice", key)
		fp := ssh.FingerprintSHA256(key)

		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		set, err := b.Service().KeyResolver().Keys(ctx, "alice", fp)
		if err != nil || set.Source[fp] != keys.SourceGitHubSigning {
			t.Fatalf("Keys = %+v, %v, want the signing key", set, err)
		}
		before := len(b.GitHub().Requests())
		if _, err := b.Service().KeyResolver().Keys(ctx, "alice", fp); err != nil {
			t.Fatalf("Keys again: %v", err)
		}
		if after := len(b.GitHub().Requests()); after != before {
			t.Errorf("a second lookup made %d requests, want it served from the cache", after-before)
		}
		// The cache runs on the clock of the test: after its TTL the entry is
		// asked for again.
		b.Advance(11 * time.Minute)
		if _, err := b.Service().KeyResolver().Keys(ctx, "alice", fp); err != nil {
			t.Fatalf("Keys after the TTL: %v", err)
		}
		if after := len(b.GitHub().Requests()); after == before {
			t.Error("an entry older than its TTL was served without a request")
		}

		info := getInfo(t, b)
		if !info.Signing.RequireSigned || !slices.Equal(info.Signing.Algorithms, []string{wire.AlgHMAC, wire.AlgSSHSig}) {
			t.Errorf("info.signing = %+v", info.Signing)
		}
	})
	t.Run("static", func(t *testing.T) {
		key := testKey(t)
		b := brokertest.New(t, brokertest.WithStaticKeys(map[string][]ssh.PublicKey{"alice": {key}}))
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		set, err := b.Service().KeyResolver().Keys(ctx, "alice", "")
		if err != nil || len(set.Keys) != 1 || set.Source[ssh.FingerprintSHA256(key)] != keys.SourceStatic {
			t.Fatalf("Keys(alice) = %+v, %v, want the configured key", set, err)
		}
		if set, err := b.Service().KeyResolver().Keys(ctx, "bob", ""); err != nil || len(set.Keys) != 0 {
			t.Errorf("Keys(bob) = %+v, %v, want an empty set", set, err)
		}
		if info := getInfo(t, b); info.Signing.RequireSigned {
			t.Errorf("info.signing = %+v, want require_signed off", info.Signing)
		}
	})
}

// getInfo reads the info of the broker.
func getInfo(t *testing.T, b *brokertest.Broker) wire.InfoReply {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.URL()+wire.PathInfo, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET info: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var info wire.InfoReply
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		t.Fatalf("decode info: %v", err)
	}
	return info
}

// TestWebhooks: WithWebhooks lets a test register and clear a webhook, and
// a session with one refuses an event stream.
func TestWebhooks(t *testing.T) {
	b := brokertest.New(t, brokertest.WithWebhooks())
	alice := b.Token("alice")
	call[wire.SessionEnsureReply](t, b, wire.PathSessionEnsure, alice, wire.SessionEnsureRequest{Session: "laptop"})

	info := b.SetWebhook("alice", "laptop", "http://127.0.0.1:9/hook")
	if info.State != wire.WebhookStateActive {
		t.Fatalf("webhook state = %q, want active", info.State)
	}
	req, err := http.NewRequest(http.MethodGet, b.URL()+wire.PathStream+"?"+wire.StreamSessionParam+"=laptop", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+alice)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("attach status = %d, want 409 (webhook_active)", resp.StatusCode)
	}

	b.ClearWebhook("alice", "laptop")
	attach(t, b, alice, "laptop")
}

// TestWithOAuth: a broker started with WithOAuth has its own address as its
// public URL and serves its metadata there, before and after a restart.
func TestWithOAuth(t *testing.T) {
	b := brokertest.New(t, brokertest.WithOAuth())
	check := func(when string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.URL()+wire.PathPRM, nil)
		if err != nil {
			t.Fatalf("%s: new request: %v", when, err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s: GET %s: %v", when, wire.PathPRM, err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("%s: read: %v", when, err)
		}
		var prm struct {
			Resource string `json:"resource"`
		}
		if err := json.Unmarshal(body, &prm); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d, body %s, err %v", when, resp.StatusCode, body, err)
		}
		if want := b.URL() + wire.PathMCP; prm.Resource != want {
			t.Errorf("%s: resource = %q, want %q", when, prm.Resource, want)
		}
	}
	check("before a restart")
	b.Restart()
	check("after a restart")

	// Without the option the metadata is not served.
	plain := brokertest.New(t)
	status, body := post(t, plain, wire.PathPRM, "", struct{}{})
	if status == http.StatusOK {
		t.Errorf("a broker without WithOAuth answered %s: %s", wire.PathPRM, body)
	}
}

// TestOIDCRecheck: the issuer refusing the refresh token of a login ends its
// access when the re-check runs.
func TestOIDCRecheck(t *testing.T) {
	b := brokertest.New(t, brokertest.WithOIDC(identity.OIDCPolicy{AllowedGroups: []string{"eng"}}))
	alice, bob := b.Token("alice"), b.Token("bob")
	b.OIDC().Disable("sub-alice")
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := b.Service().RecheckRefresh(ctx); err != nil {
		t.Fatalf("RecheckRefresh: %v", err)
	}
	if status, body := post(t, b, wire.PathWhoAmI, alice, wire.Empty{}); status != http.StatusUnauthorized {
		t.Errorf("whoami of alice after the issuer refused her token = %d %s, want 401", status, body)
	}
	if status, body := post(t, b, wire.PathWhoAmI, bob, wire.Empty{}); status != http.StatusOK {
		t.Errorf("whoami of bob = %d %s, want 200", status, body)
	}
}
