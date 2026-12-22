//go:build e2e

package e2e

import (
	"database/sql"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/identity/oidcfake"
	"github.com/nnemirovsky/peerbus/internal/oauthtest"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// newOIDCFake starts a fake issuer that knows the callback of a broker that
// will listen on addr, with alice and bob in the group eng and carol outside
// it.
func newOIDCFake(t testing.TB, addr string, opts ...oidcfake.Option) *oidcfake.Server {
	t.Helper()
	opts = append([]oidcfake.Option{oidcfake.WithRedirectURI("http://" + addr + wire.PathOIDCCallback)}, opts...)
	idp := oidcfake.New(t, opts...)
	idp.SetInterval(1)
	for _, u := range []struct{ name, group string }{{"alice", "eng"}, {"bob", "eng"}, {"carol", "sales"}} {
		idp.AddUser("sub-"+u.name, oidcfake.Claims{
			"preferred_username": u.name,
			"groups":             []string{u.group},
			"email":              u.name + "@example.org",
			"email_verified":     true,
		})
	}
	return idp
}

// startOIDC starts a fake issuer and a broker that runs the oidc provider
// against it. The OAuth facade is on, so the broker has a public URL and the
// browser login when the issuer has no device endpoint.
func startOIDC(t testing.TB, fakeOpts []oidcfake.Option, opts ...brokerOption) (*oidcfake.Server, *broker) {
	t.Helper()
	addr := freeAddr(t)
	idp := newOIDCFake(t, addr, fakeOpts...)
	opts = append([]brokerOption{withAddr(addr), withOIDC(idp), withOAuth()}, opts...)
	return idp, startBroker(t, opts...)
}

// oidcUser logs a user in to an oidc broker through the device flow as the
// account sub and binds the session.
func oidcUser(t testing.TB, b *broker, idp *oidcfake.Server, login, session string) *user {
	t.Helper()
	u := newUser(t, b, login)
	if res := u.loginOIDC(idp, "sub-"+login); res.code != 0 {
		t.Fatalf("login of %s: exit %d: %s", login, res.code, res.stderr)
	}
	u.use(session)
	return u
}

// noSecrets fails the test when text holds one of the secrets.
func noSecrets(t testing.TB, what, text string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if s != "" && strings.Contains(text, s) {
			t.Errorf("%s holds a secret it must not show", what)
		}
	}
}

// issuerSecrets returns what the issuer handed out that no output may hold:
// every access, ID and refresh token (an ID token starts with "eyJ", as
// every JWT does) and the client secret.
func issuerSecrets(idp *oidcfake.Server) []string {
	return append(idp.Issued(), "eyJ", idp.ClientSecret())
}

var (
	signInAddress = regexp.MustCompile(`to sign in: (\S+)`)
	pageAddress   = regexp.MustCompile(`<a href="(http[^"]*)">`)
)

// browserLogin starts `peerbus login` with args for u and returns the process
// and the address it asks the user to open.
func browserLogin(t testing.TB, u *user, args ...string) (*proc, string) {
	t.Helper()
	p := start(t, "peerbus login (browser)", u.spec(append([]string{"login", "--url", u.b.url}, args...)...))
	return p, p.waitOutput(signInAddress, true)[1]
}

// browse plays the browser: it opens the sign-in address, follows the
// redirects through the issuer and back to the broker with the cookies it
// was given, and returns the address of the result page (the loopback address
// of the client, with the one-time code or the error) and the page itself.
func browse(t testing.TB, address string) (target, page string) {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("make a cookie jar: %v", err)
	}
	c := &http.Client{Jar: jar, Timeout: cmdTimeout}
	resp, err := c.Get(address)
	if err != nil {
		t.Fatalf("open the sign-in address: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatalf("read the result page: %v", err)
	}
	m := pageAddress.FindSubmatch(body)
	if resp.StatusCode != http.StatusOK || m == nil {
		t.Fatalf("the browser ended on %d with no address to go on to:\n%s", resp.StatusCode, body)
	}
	return html.UnescapeString(string(m[1])), string(body)
}

// deliver makes the request the browser makes to the loopback address of the
// client.
func deliver(t testing.TB, target string) {
	t.Helper()
	c := &http.Client{Timeout: cmdTimeout}
	resp, err := c.Get(target)
	if err != nil {
		t.Fatalf("go to the loopback address of the client: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the loopback address of the client answered %d", resp.StatusCode)
	}
}

// queryOf returns one query parameter of an address.
func queryOf(t testing.TB, address, name string) string {
	t.Helper()
	i := strings.Index(address, "?")
	if i < 0 {
		t.Fatalf("no query in %q", address)
	}
	for _, pair := range strings.Split(address[i+1:], "&") {
		if k, v, ok := strings.Cut(pair, "="); ok && k == name {
			return v
		}
	}
	return ""
}

// TestOIDCDeviceLogin: the default `login` takes the device flow of the
// issuer, `status` names the provider and says that sender keys are pins
// only, and two oidc users exchange a message.
func TestOIDCDeviceLogin(t *testing.T) {
	idp, b := startOIDC(t, nil)
	alice := oidcUser(t, b, idp, "alice", "desk")
	bob := oidcUser(t, b, idp, "bob", "laptop")

	st := alice.status()
	if !st.Identity.LoggedIn || st.Identity.Login != "alice" || st.Broker.Provider != "oidc" {
		t.Fatalf("status after login: %+v", st)
	}
	out := alice.must("status").stdout
	for _, want := range []string{"oidc provider", "provider: oidc (recorded at login)", "pins only"} {
		if !strings.Contains(out, want) {
			t.Errorf("status lacks %q:\n%s", want, out)
		}
	}

	alice.must("send", "--to", bob.peer(), "hello-from-the-issuer")
	got := bob.pull()
	requireTexts(t, "the receiver", got, "hello-from-the-issuer")
	if got[0].from != alice.peer() || got[0].tier != string(trust.TierAttested) {
		t.Fatalf("the message = %+v, want from %s, attested", got[0], alice.peer())
	}

	log := b.p.stderr.String()
	noSecrets(t, "the broker log", log, append(issuerSecrets(idp), alice.token(), bob.token())...)
}

// TestOIDCBrowserLogin: an issuer without a device endpoint. The plain `login`
// takes the browser path, and a scripted browser plays the sign-in through the
// broker, the issuer and back to the loopback address of the client.
func TestOIDCBrowserLogin(t *testing.T) {
	idp, b := startOIDC(t, []oidcfake.Option{oidcfake.WithoutDevice(), oidcfake.WithClientSecret("client-secret-" + strings.Repeat("0123456789", 3))})
	if !strings.Contains(b.p.stderr.String(), "browser_login=true") {
		t.Fatalf("the start log does not say the browser login is on:\n%s", b.p.stderr.String())
	}
	u := newUser(t, b, "alice")
	p, address := browserLogin(t, u)

	idp.AuthorizeAs("sub-alice")
	target, page := browse(t, address)
	if !strings.Contains(page, "login --paste") {
		t.Errorf("the result page does not say what to do on another computer")
	}
	code, state := queryOf(t, target, "code"), queryOf(t, target, "state")
	if code == "" || state == "" {
		t.Fatalf("the loopback address carries no code or state: %s", target)
	}
	deliver(t, target)
	if exit := p.wait(cmdTimeout); exit != 0 {
		t.Fatalf("login: exit %d\nstderr:\n%s", exit, p.stderr.String())
	}
	if out := p.stdout.all.String(); !strings.Contains(out, "logged in to "+b.url+" as alice") {
		t.Fatalf("login printed %q", out)
	}
	if st := u.status(); !st.Identity.LoggedIn || st.Identity.Login != "alice" || st.Broker.Provider != "oidc" {
		t.Fatalf("status after the browser login: %+v", st)
	}
	token := u.token()
	if login, err := whoAmI(t, b.url, token); err != nil || login != "alice" {
		t.Fatalf("the login token: %q, %v", login, err)
	}

	// the one-time code and the state stay in the page and the loopback request
	noSecrets(t, "the output of login", p.stdout.all.String()+p.stderr.String(), append(issuerSecrets(idp), code, state, token)...)
	noSecrets(t, "the broker log", b.p.stderr.String(), append(issuerSecrets(idp), code, state, token, address)...)
}

// TestOIDCBrowserLoginPaste: the browser is on another computer, so the
// address of the result page is handed to the waiting client by
// `login --paste` from a second process.
func TestOIDCBrowserLoginPaste(t *testing.T) {
	idp, b := startOIDC(t, []oidcfake.Option{oidcfake.WithoutDevice()})
	u := newUser(t, b, "alice")
	p, address := browserLogin(t, u)

	idp.AuthorizeAs("sub-alice")
	target, _ := browse(t, address)

	s := newUser(t, b, "alice").spec("login", "--paste")
	s.stdin, s.hasStdin = target+"\n", true
	pasted := runSpec(t, s)
	if pasted.code != 0 || !strings.Contains(pasted.stdout+pasted.stderr, "delivered the sign-in to the client on localhost:") {
		t.Fatalf("login --paste: exit %d\nstdout:\n%s\nstderr:\n%s", pasted.code, pasted.stdout, pasted.stderr)
	}
	noSecrets(t, "the output of login --paste", pasted.stdout+pasted.stderr, queryOf(t, target, "code"), queryOf(t, target, "state"))
	if exit := p.wait(cmdTimeout); exit != 0 {
		t.Fatalf("login: exit %d\nstderr:\n%s", exit, p.stderr.String())
	}
	if st := u.status(); !st.Identity.LoggedIn || st.Identity.Login != "alice" {
		t.Fatalf("status after the pasted sign-in: %+v", st)
	}
}

// auditEvents returns the events of the audit log of a stopped broker.
func auditEvents(t testing.TB, dbPath string) []string {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open the database: %v", err)
	}
	defer func() { _ = db.Close() }()
	rows, err := db.Query(`SELECT CAST(event AS TEXT) FROM audit ORDER BY seq`)
	if err != nil {
		t.Fatalf("read the audit log: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var events []string
	for rows.Next() {
		var e string
		if err := rows.Scan(&e); err != nil {
			t.Fatalf("read an audit row: %v", err)
		}
		events = append(events, e)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read the audit log: %v", err)
	}
	return events
}

// TestOIDCRecheckRevokes: the issuer disables an account, the re-check of the
// broker (every second here) finds the refresh token refused, and the login
// token of the account stops working while another account's keeps working.
func TestOIDCRecheckRevokes(t *testing.T) {
	idp, b := startOIDC(t, nil, withEnv("PEERBUS_OIDC_RECHECK", "1s"))
	alice := oidcUser(t, b, idp, "alice", "desk")
	bob := oidcUser(t, b, idp, "bob", "laptop")
	aliceToken := alice.token()
	if login, err := whoAmI(t, b.url, aliceToken); err != nil || login != "alice" {
		t.Fatalf("the token of alice before the refusal: %q, %v", login, err)
	}

	idp.Disable("sub-alice")
	brokertest.Eventually(t, waitTimeout, "the re-check to end the access of alice", func() bool {
		_, err := whoAmI(t, b.url, aliceToken)
		return err != nil
	})
	_, err := whoAmI(t, b.url, aliceToken)
	requireUnauthorized(t, "the token of alice after the refusal", err)
	if st := alice.status(); st.Identity.LoggedIn {
		t.Fatalf("status after the refusal: %+v", st)
	}
	if st := bob.status(); !st.Identity.LoggedIn || st.Identity.Login != "bob" {
		t.Fatalf("status of bob after the refusal of alice: %+v", st)
	}

	b.stop()
	b.verifyAudit()
	var found bool
	for _, e := range auditEvents(t, b.db) {
		if strings.Contains(e, `"event":"token_revoke"`) && strings.Contains(e, `"reason":"issuer_refused"`) {
			found = true
		}
	}
	if !found {
		t.Fatal("the audit log holds no token_revoke with the reason issuer_refused")
	}
	noSecrets(t, "the broker log", b.p.stderr.String(), append(issuerSecrets(idp), aliceToken)...)
	noSecrets(t, "the audit log", strings.Join(auditEvents(t, b.db), "\n"), append(issuerSecrets(idp), aliceToken)...)
}

// TestOIDCPolicyDeny: an account outside the allowed groups is refused on the
// device flow and on the browser login, with the fixed messages and exit 1.
func TestOIDCPolicyDeny(t *testing.T) {
	idp, b := startOIDC(t, nil)
	t.Run("device", func(t *testing.T) {
		u := newUser(t, b, "carol")
		res := u.loginOIDC(idp, "sub-carol")
		if res.code != 1 || !strings.Contains(res.stderr, "this login is not allowed on this broker") {
			t.Fatalf("login of an account outside the group: exit %d, want 1 and the refusal\nstdout:\n%s\nstderr:\n%s",
				res.code, res.stdout, res.stderr)
		}
		if st := u.status(); st.Identity.LoggedIn {
			t.Fatalf("a refused login left the user logged in: %+v", st)
		}
	})
	t.Run("browser", func(t *testing.T) {
		u := newUser(t, b, "carol")
		p, address := browserLogin(t, u, "--browser")
		idp.AuthorizeAs("sub-carol")
		target, page := browse(t, address)
		if queryOf(t, target, "error") != "access_denied" || strings.Contains(target, "code=") {
			t.Fatalf("the loopback address of a refused account = %s, want error=access_denied and no code", target)
		}
		if !strings.Contains(page, "not allowed on this broker") {
			t.Errorf("the result page does not say the account is refused:\n%s", page)
		}
		deliver(t, target)
		exit := p.wait(cmdTimeout)
		if exit != 1 || !strings.Contains(p.stderr.String(), "this login is not allowed on this broker") {
			t.Fatalf("browser login of an account outside the group: exit %d\nstderr:\n%s", exit, p.stderr.String())
		}
		if st := u.status(); st.Identity.LoggedIn {
			t.Fatalf("a refused login left the user logged in: %+v", st)
		}
	})
}

// TestOIDCFacadeSignIn: the authorize page of the OAuth facade offers the
// issuer sign-in, and the grant it makes opens /mcp. An account outside the
// group is refused with access_denied.
func TestOIDCFacadeSignIn(t *testing.T) {
	idp, b := startOIDC(t, nil)
	c := oauthHost(t, b)
	tokens := signIn(t, c, oauthtest.Issuer(func() { idp.AuthorizeAs("sub-alice") }), oauthtest.AuthorizeOptions{})
	if tokens.AccessToken == "" || tokens.RefreshToken == "" {
		t.Fatalf("tokens = %+v", tokens)
	}
	if got := peersStatus(t, c); got != http.StatusOK {
		t.Fatalf("/mcp after the issuer sign-in answered %d", got)
	}
	noSecrets(t, "the broker log", b.p.stderr.String(), append(issuerSecrets(idp), tokens.AccessToken, tokens.RefreshToken)...)

	denied := oauthHost(t, b)
	a, err := denied.Authorize(t.Context(), oauthtest.Issuer(func() { idp.AuthorizeAs("sub-carol") }))
	if err != nil {
		t.Fatalf("the sign-in of an account outside the group: %v", err)
	}
	if a.ErrorCode != "access_denied" || a.Code != "" {
		t.Fatalf("an account outside the group: error %q, code %q; want access_denied and no code", a.ErrorCode, a.Code)
	}
}

// TestOIDCNameHeld: a second account whose login claim is the name of an
// account that holds it is refused. The operator's `token revoke` releases
// the name, and the second account then takes it over.
func TestOIDCNameHeld(t *testing.T) {
	idp, b := startOIDC(t, nil)
	idp.AddUser("sub-alice-2", oidcfake.Claims{
		"preferred_username": "alice",
		"groups":             []string{"eng"},
		"email":              "alice@other.example",
		"email_verified":     true,
	})
	alice := oidcUser(t, b, idp, "alice", "desk")
	aliceToken := alice.token()

	second := newUser(t, b, "alice")
	res := second.loginOIDC(idp, "sub-alice-2")
	if res.code != 1 || !strings.Contains(res.stderr, "this login is not allowed on this broker") {
		t.Fatalf("login of the second account: exit %d, want 1 and the refusal\nstdout:\n%s\nstderr:\n%s", res.code, res.stdout, res.stderr)
	}
	if login, err := whoAmI(t, b.url, aliceToken); err != nil || login != "alice" {
		t.Fatalf("the holder lost the name to a refused login: %q, %v", login, err)
	}

	revoked := runPlain(t, "token", "revoke", "--login", "alice", "--db", b.db)
	if revoked.code != 0 {
		t.Fatalf("token revoke: exit %d\nstderr:\n%s", revoked.code, revoked.stderr)
	}
	_, err := whoAmI(t, b.url, aliceToken)
	requireUnauthorized(t, "the token of the holder after the revocation", err)

	res = second.loginOIDC(idp, "sub-alice-2")
	if res.code != 0 {
		t.Fatalf("login of the second account after the release: exit %d\nstderr:\n%s", res.code, res.stderr)
	}
	if login, err := whoAmI(t, b.url, second.token()); err != nil || login != "alice" {
		t.Fatalf("the token of the second account: %q, %v", login, err)
	}
}

// TestOIDCStaticKeys: PEERBUS_STATIC_KEYS gives the broker the key of a login
// of an oidc broker. It verifies a signed send, and a receiver shows the
// message as attested without a pin and as signed with one.
func TestOIDCStaticKeys(t *testing.T) {
	addr := freeAddr(t)
	idp := newOIDCFake(t, addr)

	// alice's key exists before the broker starts: key init needs no broker
	alice := newUser(t, nil, "alice")
	res := alice.must("key", "init")
	keyFile := filepath.Join(alice.dir, "id_ed25519_peerbus")
	pub, err := os.ReadFile(keyFile + ".pub")
	if err != nil {
		t.Fatalf("read the public key: %v", err)
	}
	if !strings.Contains(res.stdout, "peerbus key pin YOUR-LOGIN") {
		t.Errorf("key init does not say that an oidc broker needs a pin:\n%s", res.stdout)
	}

	b := startBroker(t, withAddr(addr), withOIDC(idp), withEnv("PEERBUS_STATIC_KEYS", "alice="+strings.TrimSpace(string(pub))))
	alice.b = b
	if res := alice.loginOIDC(idp, "sub-alice"); res.code != 0 {
		t.Fatalf("login of alice: exit %d\nstderr:\n%s", res.code, res.stderr)
	}
	alice.use("signer")
	bob := oidcUser(t, b, idp, "bob", "receiver")

	pullChecked := func(what string) pulledRecord {
		t.Helper()
		var rec pulledRecord
		lines := strings.Split(strings.TrimSpace(bob.must("pull", "--json").stdout), "\n")
		if len(lines) != 1 {
			t.Fatalf("%s: pull printed %d lines, want 1", what, len(lines))
		}
		if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil {
			t.Fatalf("%s: a line of pull --json is not a record: %v", what, err)
		}
		return rec
	}

	sent := alice.must("send", "--to", bob.peer(), "signed-with-a-listed-key")
	if !strings.Contains(sent.stdout, "(signed)") {
		t.Fatalf("send did not report a signature: %q", sent.stdout)
	}
	rec := pullChecked("without a pin")
	if rec.Attestation.SigCheck != wire.SigCheckVerified {
		t.Errorf("the broker's check of the signature = %q, want %q", rec.Attestation.SigCheck, wire.SigCheckVerified)
	}
	if rec.Tier != string(trust.TierAttested) {
		t.Errorf("tier without a pin = %q, want attested: an oidc broker has no key server for the receiver", rec.Tier)
	}

	bob.must("key", "pin", "alice", "@"+keyFile+".pub")
	alice.must("send", "--to", bob.peer(), "signed-and-pinned")
	rec = pullChecked("with a pin")
	if rec.Tier != string(trust.TierSigned) {
		t.Errorf("tier with a pin = %q, want signed", rec.Tier)
	}
}

// serveOnce runs `peerbus serve` with env over a fresh database and returns
// what it did before it ended.
func serveOnce(t testing.TB, env ...string) result {
	t.Helper()
	env = append(env, "PEERBUS_LISTEN="+freeAddr(t), "PEERBUS_DB="+filepath.Join(t.TempDir(), "peerbus.db"))
	return runSpec(t, spec{args: []string{"serve"}, env: env})
}

// TestOIDCStartRefusals: a configuration that cannot work ends `serve` with
// exit 2 and a message that names the setting, and a working one logs what
// the operator needs at start.
func TestOIDCStartRefusals(t *testing.T) {
	base := func(idp *oidcfake.Server) []string {
		return []string{
			"PEERBUS_OIDC_ISSUER=" + idp.URL(), "PEERBUS_OIDC_CLIENT_ID=" + idp.ClientID(),
			"PEERBUS_OIDC_ALLOWED_GROUPS=eng", "PEERBUS_OIDC_KEY=" + oidcKey(),
		}
	}
	t.Run("neither login flow", func(t *testing.T) {
		idp := newOIDCFake(t, "127.0.0.1:1", oidcfake.WithoutDevice())
		res := serveOnce(t, base(idp)...)
		if res.code != 2 || !strings.Contains(res.stderr, "PEERBUS_PUBLIC_URL") || !strings.Contains(res.stderr, wire.PathOIDCCallback) {
			t.Fatalf("serve: exit %d, want 2 naming PEERBUS_PUBLIC_URL and the callback\nstderr:\n%s", res.code, res.stderr)
		}
	})
	t.Run("a discovery document of another issuer", func(t *testing.T) {
		idp := newOIDCFake(t, "127.0.0.1:1", oidcfake.WithDiscoveryIssuer("https://other.example"))
		res := serveOnce(t, base(idp)...)
		if res.code != 2 || !strings.Contains(res.stderr, "issuer") {
			t.Fatalf("serve: exit %d, want 2 naming the issuer\nstderr:\n%s", res.code, res.stderr)
		}
		noSecrets(t, "the start log", res.stderr, "other.example")
	})
	t.Run("the re-check without a key", func(t *testing.T) {
		idp := newOIDCFake(t, "127.0.0.1:1")
		env := base(idp)
		env = env[:len(env)-1]
		res := serveOnce(t, env...)
		if res.code != 2 || !strings.Contains(res.stderr, "PEERBUS_OIDC_KEY") {
			t.Fatalf("serve: exit %d, want 2 naming PEERBUS_OIDC_KEY\nstderr:\n%s", res.code, res.stderr)
		}
		noSecrets(t, "the start log", res.stderr, oidcKey())
	})
	t.Run("the start log", func(t *testing.T) {
		_, b := startOIDC(t, nil)
		log := b.p.stderr.String()
		for _, want := range []string{
			"provider=oidc", "device_flow=true", "browser_login=true", "login_claim=preferred_username",
			"callback=" + b.url + wire.PathOIDCCallback, "oidc re-check on", "every=1h0m0s",
		} {
			if !strings.Contains(log, want) {
				t.Errorf("the start log lacks %q:\n%s", want, log)
			}
		}
		noSecrets(t, "the start log", log, oidcKey())
	})
}
