package broker

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// testOrgToken is the org token of the brokers that re-check memberships.
var testOrgToken = "org-token-" + strings.Repeat("0123456789", 3)

// orgPolicy admits the members of two orgs and one user by name.
var orgPolicy = identity.Policy{
	AllowedOrgs:  []string{"example-org", "other-org"},
	AllowedUsers: []string{"carol"},
}

// sweep runs a retention sweep at the time of the test clock.
func (tb *testBroker) sweep(t *testing.T) {
	t.Helper()
	if err := tb.svc.Sweep(tb.clock.Now()); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
}

// topicNames returns the names of the topics the broker lists.
func (tb *testBroker) topicNames(t *testing.T) []string {
	t.Helper()
	list := decodeReply[wire.TopicListReply](t, tb.post(t, wire.PathTopicList, tb.token(t, "alice"), wire.TopicListRequest{}))
	names := make([]string, 0, len(list.Topics))
	for _, topic := range list.Topics {
		names = append(names, topic.Name)
	}
	return names
}

// sessionNames returns the peer names of the sessions the broker lists.
func (tb *testBroker) sessionNames(t *testing.T) []string {
	t.Helper()
	list, err := tb.svc.SessionList(Caller{}, wire.SessionListRequest{})
	if err != nil {
		t.Fatalf("SessionList: %v", err)
	}
	names := make([]string, 0, len(list.Sessions))
	for _, session := range list.Sessions {
		names = append(names, session.Name)
	}
	return names
}

// identityOf reads the identity row of a login.
func (tb *testBroker) identityOf(t *testing.T, login string) store.Identity {
	t.Helper()
	id, err := tb.store.GetIdentity(login)
	if err != nil {
		t.Fatalf("GetIdentity(%s): %v", login, err)
	}
	return id
}

// recheck runs a membership re-check that has to succeed.
func (tb *testBroker) recheck(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	if err := tb.svc.RecheckMembership(ctx); err != nil {
		t.Fatalf("RecheckMembership: %v", err)
	}
}

// memberChecks returns the org member checks the fake GitHub received.
func (tb *testBroker) memberChecks() []string {
	var checks []string
	for _, request := range tb.gh.Requests() {
		if strings.Contains(request, "/members/") {
			checks = append(checks, request)
		}
	}
	return checks
}

// runBackground starts the periodic work of the broker and returns the
// function that stops it and waits until it has returned.
func (tb *testBroker) runBackground(t *testing.T) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		tb.svc.RunBackground(ctx)
	}()
	stop = func() {
		t.Helper()
		cancel()
		select {
		case <-done:
		case <-time.After(streamTimeout):
			t.Fatal("RunBackground did not return when its context ended")
		}
	}
	t.Cleanup(stop)
	return stop
}

// TestSweep_Messages: a sweep deletes the messages that are older than the
// retention and nothing else. It is not an event of the audit log.
func TestSweep_Messages(t *testing.T) {
	tb := twoPeers(t, withConfig(func(c *Config) { c.Retention = 24 * time.Hour }))
	tb.mustSubscribe(t, "bob", "desk", "news", "")
	old := tb.appendMessages(t, topicLog("news"), "alice/laptop", 2)
	tb.clock.Advance(23 * time.Hour)
	fresh := tb.appendMessages(t, topicLog("news"), "alice/laptop", 1)
	// The sessions stay in use, so only the retention is at work.
	tb.ensureSession(t, "alice", "laptop")
	tb.ensureSession(t, "bob", "desk")
	tb.clock.Advance(2 * time.Hour)
	before := tb.auditEvents(t)

	tb.sweep(t)
	if after := tb.auditEvents(t); !slices.Equal(after, before) {
		t.Errorf("the sweep wrote audit events: %v", after[len(before):])
	}
	if got := tb.unread(t, "bob", "desk"); !slices.Equal(got, fresh) {
		t.Errorf("unread after the sweep = %v, want %v", got, fresh)
	}
	for _, id := range old {
		if _, err := tb.store.GetMessage(id); !errors.Is(err, store.ErrUnknownMessage) {
			t.Errorf("GetMessage(%s) = %v, want ErrUnknownMessage", id, err)
		}
	}
	// A seq is not used again: the log goes on behind the pruned messages.
	if head := tb.head(t, topicLog("news")); head != 3 {
		t.Errorf("head = %d, want 3", head)
	}
	if !strings.Contains(tb.log.String(), `msg="retention sweep" messages=2 topics=0 sessions=0 tokens=0`) {
		t.Errorf("the log does not report the sweep:\n%s", tb.log.String())
	}
}

// TestSweep_Topics: a sweep deletes a topic only when it has no message
// left, nobody subscribes to it and nothing happened in it inside the
// retention. Each deleted topic is an audit event.
func TestSweep_Topics(t *testing.T) {
	tb := twoPeers(t, withConfig(func(c *Config) { c.Retention = 24 * time.Hour }))
	alice := tb.token(t, "alice")
	ensure := func(topic string) {
		t.Helper()
		decodeReply[wire.TopicEnsureReply](t, tb.post(t, wire.PathTopicEnsure, alice, wire.TopicRequest{Topic: topic}))
	}
	ensure("quiet")
	tb.appendMessages(t, topicLog("emptied"), "alice/laptop", 2)
	tb.mustSubscribe(t, "bob", "desk", "subscribed", "")
	tb.clock.Advance(23 * time.Hour)
	ensure("fresh")
	tb.appendMessages(t, topicLog("busy"), "alice/laptop", 1)
	tb.ensureSession(t, "alice", "laptop")
	tb.ensureSession(t, "bob", "desk")
	tb.clock.Advance(2 * time.Hour)
	before := tb.auditEvents(t)

	tb.sweep(t)
	if got, want := tb.topicNames(t), []string{"busy", "fresh", "subscribed"}; !slices.Equal(got, want) {
		t.Errorf("topics after the sweep = %v, want %v", got, want)
	}
	wantError(t, tb.post(t, wire.PathTopicInfo, alice, wire.TopicRequest{Topic: "quiet"}), wire.CodeUnknownTopic)
	// The topic whose messages went in this sweep goes with them.
	wantAudit := []string{
		`{"event":"topic_delete","topic":"emptied"}`,
		`{"event":"topic_delete","topic":"quiet"}`,
	}
	if got := tb.auditEvents(t)[len(before):]; !slices.Equal(got, wantAudit) {
		t.Errorf("audit events of the sweep = %v, want %v", got, wantAudit)
	}

	// A topic somebody still subscribes to stays, however long it is silent.
	tb.clock.Advance(1000 * time.Hour)
	tb.ensureSession(t, "bob", "desk")
	tb.sweep(t)
	if got, want := tb.topicNames(t), []string{"subscribed"}; !slices.Equal(got, want) {
		t.Errorf("topics after the second sweep = %v, want %v", got, want)
	}
	// A deleted topic comes back empty, as a new one.
	sub := tb.mustSubscribe(t, "bob", "desk", "quiet", "")
	if sub.Head != 0 || sub.Cursor != 0 {
		t.Errorf("subscription to the topic that came back = %+v, want an empty log", sub)
	}
}

// TestSweep_Sessions: a sweep deletes the sessions that were not used for
// the session lifetime, with their inbox, records each as an audit event and
// ends the event stream that still follows one.
func TestSweep_Sessions(t *testing.T) {
	tb := twoPeers(t, withConfig(func(c *Config) { c.SessionTTL = 48 * time.Hour }))
	tb.ensureSession(t, "alice", "desk")
	direct := tb.sendDirect(t, "bob", "desk", "alice/laptop", "for the laptop")
	// The stream does not keep the session alive here: a keep-alive is 20
	// seconds away.
	laptop := tb.attachAs(t, "alice", "laptop")
	laptop.backlog(t)
	desk := tb.attachAs(t, "alice", "desk")
	desk.backlog(t)

	tb.clock.Advance(47 * time.Hour)
	tb.ensureSession(t, "alice", "desk")
	tb.ensureSession(t, "bob", "desk")
	tb.clock.Advance(2 * time.Hour)
	before := tb.auditEvents(t)

	tb.sweep(t)
	apiErr := laptop.errorEvent(t, wire.CodeUnknownSession)
	if !strings.Contains(apiErr.Message, `"laptop"`) {
		t.Errorf("message %q does not name the session", apiErr.Message)
	}
	tb.wantAttached(t, "alice/desk")
	if got, want := tb.sessionNames(t), []string{"alice/desk", "bob/desk"}; !slices.Equal(got, want) {
		t.Errorf("sessions after the sweep = %v, want %v", got, want)
	}
	wantAudit := []string{`{"event":"session_delete","session":"alice/laptop","reason":"expired"}`}
	if got := tb.auditEvents(t)[len(before):]; !slices.Equal(got, wantAudit) {
		t.Errorf("audit events of the sweep = %v, want %v", got, wantAudit)
	}
	// The inbox went with the session, and so did what waited in it.
	if _, err := tb.store.GetLog(inboxLog("alice/laptop")); !errors.Is(err, store.ErrUnknownLog) {
		t.Errorf("GetLog(inbox of the expired session) = %v, want ErrUnknownLog", err)
	}
	wantError(t, tb.getMessage(t, "bob", direct.ID), wire.CodeUnknownMessage)
	wantError(t, tb.sendMessage(t, "bob", "desk", wire.SendMessage{
		Kind: wire.KindDirect, To: "alice/laptop", Body: textBody("anybody there?"),
	}), wire.CodeUnknownRecipient)
	// The session that is left keeps its stream.
	sent := tb.sendDirect(t, "bob", "desk", "alice/desk", "still there")
	if msg := desk.message(t); msg.ID != sent.ID {
		t.Errorf("record = %s, want %s", msg.ID, sent.ID)
	}
}

// TestSweep_Tokens: a sweep deletes the tokens that have expired and the
// ones that were revoked more than a day ago.
func TestSweep_Tokens(t *testing.T) {
	tb := newTestBroker(t)
	start := tb.clock.Now()
	create := func(name string, expires time.Time) string {
		t.Helper()
		hash := identity.HashToken("token-" + name + "-" + strings.Repeat("x", 32))
		if _, err := tb.store.CreateToken(store.Token{Hash: hash, Login: "alice", Label: labelLogin, Expires: expires}); err != nil {
			t.Fatalf("CreateToken(%s): %v", name, err)
		}
		return hash
	}
	revoke := func(hash string) {
		t.Helper()
		if _, err := tb.store.RevokeToken(hash); err != nil {
			t.Fatalf("RevokeToken: %v", err)
		}
	}
	expired := create("expired", start.Add(time.Hour))
	lasting := create("lasting", start.Add(100*time.Hour))
	revokedLongAgo := create("revoked-long-ago", time.Time{})
	revoke(revokedLongAgo)
	tb.clock.Advance(20 * time.Hour)
	revokedLately := create("revoked-lately", time.Time{})
	revoke(revokedLately)
	tb.clock.Advance(5 * time.Hour)
	before := tb.auditEvents(t)

	tb.sweep(t)
	rows, err := tb.store.ListTokens("alice")
	if err != nil {
		t.Fatalf("ListTokens: %v", err)
	}
	var left []string
	for _, row := range rows {
		left = append(left, row.Hash)
	}
	want := []string{identity.HashToken(tb.token(t, "alice")), lasting, revokedLately}
	slices.Sort(left)
	slices.Sort(want)
	if !slices.Equal(left, want) {
		t.Errorf("tokens after the sweep = %v, want %v (expired %s and long revoked %s gone)",
			left, want, expired, revokedLongAgo)
	}
	if after := tb.auditEvents(t); !slices.Equal(after, before) {
		t.Errorf("the sweep wrote audit events: %v", after[len(before):])
	}
	decodeReply[wire.WhoAmIReply](t, tb.whoami(t, tb.token(t, "alice")))
}

// TestSweep_NothingToDo: a sweep that finds nothing changes nothing and says
// nothing.
func TestSweep_NothingToDo(t *testing.T) {
	tb := twoPeers(t)
	tb.sendText(t, "alice", "laptop", "news", "hello")
	tb.mustSubscribe(t, "bob", "desk", "news", "")
	before := tb.auditEvents(t)

	tb.sweep(t)
	tb.sweep(t)
	if after := tb.auditEvents(t); !slices.Equal(after, before) {
		t.Errorf("the sweep wrote audit events: %v", after[len(before):])
	}
	if got := tb.unread(t, "bob", "desk"); len(got) != 1 {
		t.Errorf("unread = %v, want the one message", got)
	}
	if strings.Contains(tb.log.String(), "retention sweep") {
		t.Errorf("an idle sweep was logged:\n%s", tb.log.String())
	}
}

// TestSweep_StoreFailure: a step that fails does not hide the others; the
// error names each.
func TestSweep_StoreFailure(t *testing.T) {
	tb := twoPeers(t)
	if err := tb.store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	err := tb.svc.Sweep(tb.clock.Now())
	if !errors.Is(err, store.ErrClosed) {
		t.Fatalf("Sweep on a closed store = %v, want ErrClosed", err)
	}
	if n := strings.Count(err.Error(), "sweep: "); n != 6 {
		t.Errorf("the error names %d failed steps, want 6: %v", n, err)
	}
}

// TestRecheckMembership: a login that left every allowed org loses its
// tokens, a member keeps them, and a login that moved to another allowed org
// is recorded under that org.
func TestRecheckMembership(t *testing.T) {
	tb := newTestBroker(t, withGitHub(orgPolicy), withOrgToken(testOrgToken), withKeepAlive(shortKeepAlive))
	tb.gh.AddUser("alice", 1001, "example-org")
	tb.gh.AddUser("bob", 2002, "example-org")
	tb.gh.AddUser("carol", 3003)
	tb.gh.AddUser("dave", 4004, "example-org", "other-org")
	tokens := map[string]string{}
	for _, login := range []string{"alice", "bob", "carol", "dave"} {
		tokens[login] = tb.login(t, login)
	}
	if via := tb.identityOf(t, "dave").Via; via != "org:example-org" {
		t.Fatalf("dave was admitted via %q, want org:example-org", via)
	}
	decodeReply[wire.SessionEnsureReply](t, tb.post(t, wire.PathSessionEnsure, tokens["bob"],
		wire.SessionEnsureRequest{Session: "desk"}))
	bobStream := tb.attach(t, tokens["bob"], "desk")
	bobStream.backlog(t)
	loggedIn := tb.clock.Now()

	tb.gh.RemoveFromOrg("bob", "example-org")
	tb.gh.RemoveFromOrg("dave", "example-org")
	tb.clock.Advance(time.Hour)
	checked := tb.clock.Now()
	before := tb.auditEvents(t)
	tb.recheck(t)

	// bob is in no allowed org any more.
	wantError(t, tb.whoami(t, tokens["bob"]), wire.CodeUnauthorized)
	if apiErr := bobStream.errorEvent(t, wire.CodeUnauthorized); !strings.Contains(apiErr.Message, "revoked") {
		t.Errorf("message %q does not say that the token was revoked", apiErr.Message)
	}
	wantAudit := []string{`{"event":"token_revoke","login":"bob","reason":"left_org"}`}
	if got := tb.auditEvents(t)[len(before):]; !slices.Equal(got, wantAudit) {
		t.Errorf("audit events of the re-check = %v, want %v", got, wantAudit)
	}
	// alice is where she was, dave moved, carol is allowed by name and was
	// not asked about.
	for _, tc := range []struct {
		login     string
		via       string
		checkedAt time.Time
	}{
		{"alice", "org:example-org", checked},
		{"dave", "org:other-org", checked},
		{"carol", "user", loggedIn},
	} {
		who := decodeReply[wire.WhoAmIReply](t, tb.whoami(t, tokens[tc.login]))
		if who.Via != tc.via {
			t.Errorf("%s is admitted via %q, want %q", tc.login, who.Via, tc.via)
		}
		if got := tb.identityOf(t, tc.login).CheckedAt; !got.Equal(tc.checkedAt) {
			t.Errorf("checked_at of %s = %s, want %s", tc.login, got, tc.checkedAt)
		}
	}
	if got := tb.identityOf(t, "bob").CheckedAt; !got.Equal(loggedIn) {
		t.Errorf("checked_at of bob = %s, want the time of the login %s", got, loggedIn)
	}
	for _, check := range tb.memberChecks() {
		if strings.HasSuffix(check, "/members/carol") {
			t.Errorf("the re-check asked about an allowed user: %s", check)
		}
	}

	// bob stays in the list until he logs in again, and the next re-check
	// finds nothing left to revoke: that is no second event.
	tb.recheck(t)
	if got := tb.auditEvents(t)[len(before):]; !slices.Equal(got, wantAudit) {
		t.Errorf("audit events after the second re-check = %v, want %v", got, wantAudit)
	}
	// A new login is refused for as long as bob is in no allowed org.
	start := tb.startLogin(t)
	tb.gh.Approve(start.UserCode, "bob")
	wantError(t, tb.poll(t, start.Handle), wire.CodeNotAllowed)

	if !strings.Contains(tb.log.String(), `msg="tokens revoked" login=bob reason=left_org tokens=1`) {
		t.Errorf("the log does not report the revocation:\n%s", tb.log.String())
	}
	secrets := append([]string{testOrgToken}, tb.gh.Tokens()...)
	for _, token := range tokens {
		secrets = append(secrets, token)
	}
	assertNoSecret(t, "the log", tb.log.String(), secrets...)
}

// TestRecheckMembership_LoginTakenByAnotherAccount: an identity is the
// account with the numeric id it logged in with, and the member check goes by
// name. bob renames his account, another member of the org takes the name,
// and bob leaves the org. The org still has a member called bob, who is not
// the bob the broker admitted: his token must not outlive that.
func TestRecheckMembership_LoginTakenByAnotherAccount(t *testing.T) {
	tb := newTestBroker(t, withGitHub(orgPolicy), withOrgToken(testOrgToken))
	tb.gh.AddUser("alice", 1001, "example-org")
	tb.gh.AddUser("bob", 2002, "example-org")
	alice, bob := tb.login(t, "alice"), tb.login(t, "bob")

	tb.gh.Rename("bob", "bob-before")
	tb.gh.RemoveFromOrg("bob-before", "example-org")
	tb.gh.AddUser("bob", 2999, "example-org")
	before := tb.auditEvents(t)
	tb.recheck(t)

	wantError(t, tb.whoami(t, bob), wire.CodeUnauthorized)
	wantAudit := []string{`{"event":"token_revoke","login":"bob","reason":"left_org"}`}
	if got := tb.auditEvents(t)[len(before):]; !slices.Equal(got, wantAudit) {
		t.Errorf("audit events of the re-check = %v, want %v", got, wantAudit)
	}
	if who := decodeReply[wire.WhoAmIReply](t, tb.whoami(t, alice)); who.Login != "alice" {
		t.Errorf("alice lost her access: %+v", who)
	}

	// The account that holds the name now logs in and is the bob of the
	// broker from then on; the next re-check confirms it.
	newBob := tb.login(t, "bob")
	if got := tb.identityOf(t, "bob").Subject; got != "2999" {
		t.Fatalf("the subject of bob = %q, want 2999", got)
	}
	tb.recheck(t)
	if who := decodeReply[wire.WhoAmIReply](t, tb.whoami(t, newBob)); who.Login != "bob" {
		t.Errorf("the new holder lost the access: %+v", who)
	}
	wantError(t, tb.whoami(t, bob), wire.CodeUnauthorized)
}

// TestRecheckMembership_HolderChangedDuringTheCheck: the provider is asked
// without any hold, so a login can change hands between the list of
// identities and the end of the re-check. What was decided about the former
// holder (revoke bob, confirm carol through another org) must not reach the
// accounts that hold the names when the results are applied.
func TestRecheckMembership_HolderChangedDuringTheCheck(t *testing.T) {
	var tb *testBroker
	newTokens := map[string]string{}
	tb = newTestBroker(t, withProvider(githubStub(func(ids []identity.Identity) ([]identity.Identity, []identity.Identity, error) {
		byLogin := map[string]identity.Identity{}
		for _, id := range ids {
			byLogin[id.Login] = id
		}
		// While GitHub is being asked, other accounts log in under both
		// names: each gets a fresh token.
		for i, login := range []string{"bob", "carol"} {
			raw := TokenPrefix + strings.Repeat(string(rune('k'+i)), 43)
			_, _, _, err := tb.store.Login(
				store.Identity{Login: login, Provider: identity.ProviderGitHub, Subject: "9" + login, Via: "org:example-org"},
				store.Token{Hash: identity.HashToken(raw), Login: login, Label: "device"}, nil, store.NameRule{})
			if err != nil {
				t.Errorf("Login(%s): %v", login, err)
			}
			newTokens[login] = raw
		}
		carol := byLogin["carol"]
		carol.Via = "org:other-org"
		return []identity.Identity{carol}, []identity.Identity{byLogin["bob"]}, nil
	})))
	for _, id := range []store.Identity{
		{Login: "bob", Provider: identity.ProviderGitHub, Subject: "2002", Via: "org:example-org"},
		{Login: "carol", Provider: identity.ProviderGitHub, Subject: "3003", Via: "org:example-org"},
	} {
		if _, _, err := tb.store.UpsertIdentity(id); err != nil {
			t.Fatalf("UpsertIdentity(%s): %v", id.Login, err)
		}
	}
	before := tb.auditEvents(t)
	tb.recheck(t)

	if who := decodeReply[wire.WhoAmIReply](t, tb.whoami(t, newTokens["bob"])); who.Login != "bob" {
		t.Errorf("the new holder of bob lost the access: %+v", who)
	}
	carol := tb.identityOf(t, "carol")
	if carol.Subject != "9carol" || carol.Via != "org:example-org" {
		t.Errorf("the check of the former carol was recorded for the new one: %+v", carol)
	}
	if got := tb.auditEvents(t)[len(before):]; slices.ContainsFunc(got, func(ev string) bool {
		return strings.Contains(ev, `"token_revoke"`) && strings.Contains(ev, `"reason":"left_org"`)
	}) {
		t.Errorf("the re-check audited a revocation: %v", got)
	}
}

// TestRecheckMembership_Undecided: an answer of GitHub that decides nothing
// revokes nothing. Nobody loses access because the API is down or the org
// token cannot see an org.
func TestRecheckMembership_Undecided(t *testing.T) {
	tests := []struct {
		name string
		// breakIt makes the member check of the re-check fail.
		breakIt func(tb *testBroker)
		warning string
	}{
		{"the api answers 502", func(tb *testBroker) { tb.gh.FailNext(http.StatusBadGateway) }, "status 502"},
		{"the org token is refused", func(tb *testBroker) { tb.gh.SetOrgToken("another-token", true) }, "status 401"},
		{
			"the owner of the org token is not a member",
			func(tb *testBroker) { tb.gh.SetOrgToken(testOrgToken, false) },
			"status 302",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tb := newTestBroker(t, withGitHub(identity.Policy{AllowedOrgs: []string{"example-org"}}), withOrgToken(testOrgToken))
			tb.gh.AddUser("bob", 2002, "example-org")
			bob := tb.login(t, "bob")
			loggedIn := tb.clock.Now()
			tb.gh.RemoveFromOrg("bob", "example-org")
			tb.clock.Advance(time.Hour)
			before := tb.auditEvents(t)

			tt.breakIt(tb)
			tb.recheck(t)
			decodeReply[wire.WhoAmIReply](t, tb.whoami(t, bob))
			if after := tb.auditEvents(t); !slices.Equal(after, before) {
				t.Errorf("the re-check wrote audit events: %v", after[len(before):])
			}
			if got := tb.identityOf(t, "bob").CheckedAt; !got.Equal(loggedIn) {
				t.Errorf("checked_at = %s, want the time of the login %s", got, loggedIn)
			}
			log := tb.log.String()
			if !strings.Contains(log, "level=WARN") || !strings.Contains(log, "membership re-check") ||
				!strings.Contains(log, tt.warning) {
				t.Errorf("the log holds no warning with %q:\n%s", tt.warning, log)
			}
			assertNoSecret(t, "the log", log, testOrgToken, bob)

			// Once GitHub answers again, the re-check does its work.
			tb.gh.SetOrgToken(testOrgToken, true)
			tb.recheck(t)
			wantError(t, tb.whoami(t, bob), wire.CodeUnauthorized)
		})
	}
}

// TestRecheckMembership_Skipped: without an org token, and under a provider
// that has no memberships, a re-check asks nobody and changes nothing.
func TestRecheckMembership_Skipped(t *testing.T) {
	t.Run("github without an org token", func(t *testing.T) {
		tb := newTestBroker(t, withGitHub(identity.Policy{AllowedOrgs: []string{"example-org"}}))
		tb.gh.AddUser("bob", 2002, "example-org")
		bob := tb.login(t, "bob")
		tb.gh.RemoveFromOrg("bob", "example-org")
		before := tb.auditEvents(t)

		tb.recheck(t)
		decodeReply[wire.WhoAmIReply](t, tb.whoami(t, bob))
		if checks := tb.memberChecks(); len(checks) != 0 {
			t.Errorf("the re-check asked GitHub without an org token: %v", checks)
		}
		if after := tb.auditEvents(t); !slices.Equal(after, before) {
			t.Errorf("the re-check wrote audit events: %v", after[len(before):])
		}
		if strings.Contains(tb.log.String(), "membership re-check") {
			t.Errorf("a re-check that cannot run was logged:\n%s", tb.log.String())
		}
	})

	t.Run("the static provider", func(t *testing.T) {
		tb := newTestBroker(t)
		before := tb.auditEvents(t)
		tb.recheck(t)
		decodeReply[wire.WhoAmIReply](t, tb.whoami(t, tb.token(t, "alice")))
		if after := tb.auditEvents(t); !slices.Equal(after, before) {
			t.Errorf("the re-check wrote audit events: %v", after[len(before):])
		}
		// Not even the store is asked.
		if err := tb.store.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if err := tb.svc.RecheckMembership(context.Background()); err != nil {
			t.Errorf("RecheckMembership under the static provider = %v, want nil", err)
		}
	})
}

// recheckStub is a provider whose membership re-check a test writes itself.
type recheckStub struct {
	stubProvider
	recheck func([]identity.Identity) (confirmed, revoke []identity.Identity, err error)
}

func (p recheckStub) Recheck(_ context.Context, ids []identity.Identity) (confirmed, revoke []identity.Identity, err error) {
	return p.recheck(ids)
}

// githubStub returns a provider named like the GitHub one that serves
// everybody and re-checks memberships with recheck.
func githubStub(recheck func([]identity.Identity) ([]identity.Identity, []identity.Identity, error)) recheckStub {
	return recheckStub{
		stubProvider: stubProvider{name: identity.ProviderGitHub, allowed: func(identity.Identity) error { return nil }},
		recheck:      recheck,
	}
}

// TestRecheckMembership_StoreFailure: the failures of the store are what a
// re-check returns, and one of them does not stop the work on the other
// logins.
func TestRecheckMembership_StoreFailure(t *testing.T) {
	t.Run("the identities cannot be read", func(t *testing.T) {
		called := false
		tb := newTestBroker(t, withProvider(githubStub(func([]identity.Identity) ([]identity.Identity, []identity.Identity, error) {
			called = true
			return nil, nil, nil
		})))
		if err := tb.store.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		err := tb.svc.RecheckMembership(context.Background())
		if !errors.Is(err, store.ErrClosed) || !strings.Contains(err.Error(), "membership re-check") {
			t.Fatalf("RecheckMembership on a closed store = %v, want ErrClosed", err)
		}
		if called {
			t.Error("the provider was asked although the identities could not be read")
		}
	})

	t.Run("the results cannot be written", func(t *testing.T) {
		var tb *testBroker
		var got []identity.Identity
		tb = newTestBroker(t, withProvider(githubStub(func(ids []identity.Identity) ([]identity.Identity, []identity.Identity, error) {
			got = ids
			// The store goes away while the provider is asking.
			if err := tb.store.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
			return []identity.Identity{ids[0]}, []identity.Identity{ids[0], ids[1]}, nil
		})))
		// The stub is named github, so it gets the identities of that
		// provider only.
		for _, id := range []store.Identity{
			{Login: "dave", Provider: identity.ProviderGitHub, Subject: "4004", Via: "org:example-org"},
			{Login: "erin", Provider: identity.ProviderGitHub, Subject: "5005", Via: "user"},
		} {
			if _, _, err := tb.store.UpsertIdentity(id); err != nil {
				t.Fatalf("UpsertIdentity(%s): %v", id.Login, err)
			}
		}
		err := tb.svc.RecheckMembership(context.Background())
		if !errors.Is(err, store.ErrClosed) {
			t.Fatalf("RecheckMembership = %v, want ErrClosed", err)
		}
		if n := strings.Count(err.Error(), "membership re-check: "); n != 3 {
			t.Errorf("the error names %d failures, want one per login (3): %v", n, err)
		}
		want := []identity.Identity{
			{Login: "dave", Provider: identity.ProviderGitHub, Subject: "4004", Via: "org:example-org"},
			{Login: "erin", Provider: identity.ProviderGitHub, Subject: "5005", Via: "user"},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("the provider was asked about %+v, want %+v", got, want)
		}
	})

	t.Run("a confirmed login that is gone is passed over", func(t *testing.T) {
		tb := newTestBroker(t, withProvider(githubStub(func([]identity.Identity) ([]identity.Identity, []identity.Identity, error) {
			return []identity.Identity{{Login: "nobody", Provider: identity.ProviderGitHub, Subject: "1", Via: "org:example-org"}},
				[]identity.Identity{{Login: "nobody-else", Provider: identity.ProviderGitHub, Subject: "2"}}, nil
		})))
		before := tb.auditEvents(t)
		tb.recheck(t)
		if after := tb.auditEvents(t); !slices.Equal(after, before) {
			t.Errorf("the re-check wrote audit events: %v", after[len(before):])
		}
	})
}

// TestRunBackground_Sweep: the background work sweeps on its interval, with
// the time of the service's clock.
func TestRunBackground_Sweep(t *testing.T) {
	tb := twoPeers(t, withConfig(func(c *Config) {
		c.SessionTTL = time.Hour
		c.sweepInterval = 10 * time.Millisecond
	}))
	laptop := tb.attachAs(t, "alice", "laptop")
	laptop.backlog(t)
	tb.clock.Advance(59 * time.Minute)
	tb.ensureSession(t, "bob", "desk")
	tb.clock.Advance(2 * time.Minute)

	stop := tb.runBackground(t)
	if apiErr := laptop.errorEvent(t, wire.CodeUnknownSession); !strings.Contains(apiErr.Message, `"laptop"`) {
		t.Errorf("message %q does not name the session", apiErr.Message)
	}
	stop()
	if got, want := tb.sessionNames(t), []string{"bob/desk"}; !slices.Equal(got, want) {
		t.Errorf("sessions = %v, want %v", got, want)
	}
	wantAudit := []string{`{"event":"session_delete","session":"alice/laptop","reason":"expired"}`}
	if got := eventsOf(tb.auditEvents(t), auditSessionDelete); !slices.Equal(got, wantAudit) {
		t.Errorf("session_delete events = %v, want %v", got, wantAudit)
	}
}

// TestRunBackground_Recheck: with an org token the background work re-checks
// the memberships on its interval.
func TestRunBackground_Recheck(t *testing.T) {
	tb := newTestBroker(t, withGitHub(identity.Policy{AllowedOrgs: []string{"example-org"}}),
		withOrgToken(testOrgToken), withKeepAlive(shortKeepAlive),
		withConfig(func(c *Config) { c.GitHubRecheck = 10 * time.Millisecond }))
	tb.gh.AddUser("bob", 2002, "example-org")
	bob := tb.login(t, "bob")
	decodeReply[wire.SessionEnsureReply](t, tb.post(t, wire.PathSessionEnsure, bob, wire.SessionEnsureRequest{Session: "desk"}))
	s := tb.attach(t, bob, "desk")
	s.backlog(t)
	tb.gh.RemoveFromOrg("bob", "example-org")

	stop := tb.runBackground(t)
	if apiErr := s.errorEvent(t, wire.CodeUnauthorized); !strings.Contains(apiErr.Message, "revoked") {
		t.Errorf("message %q does not say that the token was revoked", apiErr.Message)
	}
	stop()
	wantAudit := []string{`{"event":"token_revoke","login":"bob","reason":"left_org"}`}
	if got := eventsOf(tb.auditEvents(t), auditTokenRevoke); !slices.Equal(got, wantAudit) {
		t.Errorf("token_revoke events = %v, want %v", got, wantAudit)
	}
}

// TestRunBackground_NoRecheck: a provider that says it cannot re-check is
// asked once and never again, and a provider without a re-check not at all.
func TestRunBackground_NoRecheck(t *testing.T) {
	const interval = 2 * time.Millisecond
	asked := make(chan struct{}, 1024)
	tb := newTestBroker(t,
		withProvider(githubStub(func([]identity.Identity) ([]identity.Identity, []identity.Identity, error) {
			asked <- struct{}{}
			return nil, nil, identity.ErrUnsupported
		})),
		withConfig(func(c *Config) { c.GitHubRecheck = interval }))
	stop := tb.runBackground(t)
	select {
	case <-asked:
	case <-time.After(streamTimeout):
		t.Fatal("the provider was never asked")
	}
	select {
	case <-asked:
		t.Error("the provider was asked again after it said that it cannot re-check")
	case <-time.After(50 * interval):
	}
	stop()

	// The static provider has no re-check: the loop runs sweeps only and
	// still ends with its context.
	static := newTestBroker(t, withConfig(func(c *Config) { c.GitHubRecheck = interval }))
	static.runBackground(t)()
}

// TestSweep_RefreshTokens: the sweep deletes the stored refresh token of a
// login that has nothing live (the broker keeps no issuer session alive for
// nobody) and keeps one that still has a live token.
func TestSweep_RefreshTokens(t *testing.T) {
	tb := newTestBroker(t)
	tokens := map[string]string{}
	for _, login := range []string{"carol", "dave"} {
		hash := identity.HashToken("token-" + login + strings.Repeat("x", 32))
		_, _, _, err := tb.store.Login(
			store.Identity{Login: login, Provider: store.ProviderOIDC, Subject: "https://idp.example#" + login, Via: "user"},
			store.Token{Hash: hash, Label: labelLogin},
			&store.SealedRefresh{ID: "g-" + login, Sealed: []byte("sealed")}, store.NameRule{})
		if err != nil {
			t.Fatalf("Login(%s): %v", login, err)
		}
		tokens[login] = hash
	}
	// Carol's only token is revoked: nothing of hers is live.
	if _, err := tb.store.RevokeToken(tokens["carol"]); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}

	tb.sweep(t)
	rows, err := tb.store.ListRefresh(store.ProviderOIDC)
	if err != nil || len(rows) != 1 || rows[0].Login != "dave" {
		t.Fatalf("refresh rows after the sweep = %+v, %v, want dave's only", rows, err)
	}
}
