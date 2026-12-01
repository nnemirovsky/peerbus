package integration

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/broker"
	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/cli"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

// sshLogins are the logins of the GitHub broker of the ssh scenarios.
var sshLogins = []string{"alice", "bob", "carol"}

// pastBackoff moves the broker's clock, which every receiver's key cache
// reads, beyond the failure backoff of a cache.
const pastBackoff = 2 * time.Minute

// recovering are the surfaces that read a held log again soon enough for a
// test: a long-running `pull --follow` waits client.DefaultHeldPause, a real
// minute, before it reads a held log again (the CLI has no knob for it, while
// the cc driver shortens it), and the separate runs of `pull` and the drains
// read it at once.
var recovering = []factory{ccFactory, cliFactory, genericFactory}

// holders are the surfaces that can hold a log back: the stream and the
// pull-based ones the rule is written for. The api driver surfaces the
// error to its caller instead.
var holders = []factory{ccFactory, cliFollowFactory, cliFactory, genericFactory}

// forEachHolder runs fn as a subtest for every surface in holders.
func forEachHolder(t *testing.T, fn func(t *testing.T, rf factory)) {
	t.Helper()
	for _, rf := range holders {
		t.Run(rf.name, func(t *testing.T) { fn(t, rf) })
	}
}

// registerKey makes a key and publishes it as an SSH signing key of login on
// the fake GitHub.
func registerKey(t testing.TB, f *fixture, login string) *sshKey {
	t.Helper()
	k := newSSHKey(t)
	f.b.GitHub().AddSigningKey(login, k.pub)
	return k
}

// signingSender starts the api driver of login/session signing with k.
func signingSender(t testing.TB, f *fixture, login, session string, k *sshKey) Driver {
	t.Helper()
	return apiFactory.start(t, f.b, driverConfig{login: login, session: session, ssh: k})
}

// wantOne fails the test unless rs holds exactly one message and returns it.
func wantOne(t testing.TB, what string, rs []Received) Received {
	t.Helper()
	if len(rs) != 1 {
		t.Fatalf("%s: got %d messages, want 1: %+v", what, len(rs), rs)
	}
	checkFrame(t, rs[0])
	return rs[0]
}

// wantTier fails the test unless m has the tier and, when note is not empty,
// a note that contains it.
func wantTier(t testing.TB, m Received, tier trust.Tier, note string) {
	t.Helper()
	if m.Tier != string(tier) {
		t.Fatalf("tier = %q (%s), want %q: %+v", m.Tier, m.Note, tier, m)
	}
	if !strings.Contains(m.Note, note) {
		t.Fatalf("note = %q, want it to contain %q", m.Note, note)
	}
	if note != "" && !strings.Contains(m.Header(), note) {
		t.Fatalf("the header does not carry the note %q: %q", note, m.Header())
	}
}

// wantCode fails the test unless err carries the wire error code.
func wantCode(t testing.TB, err error, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("the send succeeded, want %s", code)
	}
	var we *wire.Error
	if errors.As(err, &we) {
		if we.Code != code {
			t.Fatalf("error code = %q, want %q: %v", we.Code, code, err)
		}
		return
	}
	// the surfaces that print the broker's answer say the code in text
	if !strings.Contains(err.Error(), code) {
		t.Fatalf("error = %v, want code %s", err, code)
	}
}

// replayFromStart subscribes d to the topic from its beginning, so that a
// message sent before the receiver existed is read by it now.
func replayFromStart(t testing.TB, d Driver) { mustSubscribe(t, d, scenarioTopic, "start") }

// TestScenarioSSHKeyRemovedAfterMessage: a message whose key was removed from
// the sender's GitHub account after it was sent is attested for a receiver
// that reads it later, with the key it names, never dropped as invalid.
func TestScenarioSSHKeyRemovedAfterMessage(t *testing.T) {
	forEachReceiver(t, func(t *testing.T, rf factory) {
		f := githubBroker(t, sshLogins)
		key := registerKey(t, f, "alice")
		alice := signingSender(t, f, "alice", "s1", key)
		postAll(t, alice, scenarioTopic, "sent while the key was published")
		// the broker checked it while the key was there
		f.b.GitHub().RemoveKey("alice", key.pub)

		px := newGHProxy(t, f.b)
		r := rf.start(t, f.b, driverConfig{login: "bob", session: "r", github: px})
		replayFromStart(t, r)
		m := wantOne(t, "the old message", r.Receive(testTimeout))
		wantTier(t, m, trust.TierAttested, "ssh signature by a key not known for alice")
		if m.KeyFP != key.fp {
			t.Fatalf("key_fp = %q, want the key the signature names, %q", m.KeyFP, key.fp)
		}
		if px.calls() == 0 {
			t.Fatal("the receiver never asked GitHub")
		}
	})
}

// TestScenarioSSHPinOverridesGitHub: when a receiver pins keys for a login,
// only those keys bind and GitHub is not asked, whatever GitHub says.
func TestScenarioSSHPinOverridesGitHub(t *testing.T) {
	for _, pinned := range []string{"another key", "the signing key"} {
		t.Run(pinned, func(t *testing.T) {
			forEachReceiver(t, func(t *testing.T, rf factory) {
				f := githubBroker(t, sshLogins)
				key := registerKey(t, f, "alice")
				pin := key
				if pinned == "another key" {
					pin = newSSHKey(t)
				}
				alice := signingSender(t, f, "alice", "s1", key)
				px := newGHProxy(t, f.b)
				r := rf.start(t, f.b, driverConfig{
					login: "bob", session: "r", github: px,
					pins: map[string][]ssh.PublicKey{"alice": {pin.pub}},
				})
				mustSubscribe(t, r, scenarioTopic, "")
				postAll(t, alice, scenarioTopic, "who is alice")

				m := wantOne(t, "the message", r.Receive(testTimeout))
				if pinned == "another key" {
					wantTier(t, m, trust.TierAttested, "ssh signature by a key not known for alice")
				} else {
					wantTier(t, m, trust.TierSigned, "")
					if m.KeyFP != key.fp || m.KeySource != "pinned" {
						t.Fatalf("key = %q from %q, want %q pinned", m.KeyFP, m.KeySource, key.fp)
					}
				}
				if n := px.calls(); n != 0 {
					t.Fatalf("GitHub was asked %d times although the login is pinned", n)
				}
			})
		})
	}
}

// TestScenarioBrokerRewritesAttestation: a broker that rewrites the
// attestation of every record to say a key verified cannot raise a tier: a
// receiver decides from the signature and its own keys.
func TestScenarioBrokerRewritesAttestation(t *testing.T) {
	forEachReceiver(t, func(t *testing.T, rf factory) {
		f := newFixture(t)
		liar := newAttestationRewriter(t, f.b)
		stranger := newSSHKey(t)
		pinned := newSSHKey(t)
		r := rf.start(t, f.b, driverConfig{
			login: "bob", session: "r", url: liar.URL(),
			pins: map[string][]ssh.PublicKey{"alice": {pinned.pub}},
		})
		mustSubscribe(t, r, scenarioTopic, "")
		signed := signingSender(t, f, "alice", "s1", stranger)
		unsigned := apiFactory.start(t, f.b, driverConfig{login: "alice", session: "s2"})
		postAll(t, signed, scenarioTopic, "by a key nobody vouches for")
		postAll(t, unsigned, scenarioTopic, "by nobody")

		got := r.Receive(testTimeout)
		if len(got) != 2 {
			t.Fatalf("got %d messages, want 2: %+v", len(got), got)
		}
		for _, m := range got {
			checkFrame(t, m)
			if m.Tier != string(trust.TierAttested) || m.KeySource != "" {
				t.Errorf("%q: tier %q source %q, want attested with no key source", m.Body(), m.Tier, m.KeySource)
			}
			if strings.Contains(m.Framed, forgedFP) || m.KeyFP == forgedFP {
				t.Errorf("%q: the broker's key fingerprint reached the receiver: %+v", m.Body(), m)
			}
		}
		if got[0].KeyFP != stranger.fp {
			t.Errorf("key_fp = %q, want the key the signature names, %q", got[0].KeyFP, stranger.fp)
		}
		if liar.rewrites.Load() == 0 {
			t.Fatal("the lying broker rewrote nothing, so the test proved nothing")
		}
	})
}

// TestScenarioRequireSignedBroker: a broker that requires signatures refuses
// unsigned posts, HMAC posts and posts by a key it does not know, from every
// surface, stores nothing for them, takes a post by a configured key and
// records that it verified it. The receiver pins the key.
func TestScenarioRequireSignedBroker(t *testing.T) {
	for _, sf := range receivers {
		t.Run(sf.name, func(t *testing.T) {
			good := newSSHKey(t)
			f := newFixture(t,
				brokertest.WithStaticKeys(map[string][]ssh.PublicKey{"alice": {good.pub}}),
				brokertest.WithConfig(func(c *broker.Config) { c.RequireSigned = true }))
			bob := apiFactory.start(t, f.b, driverConfig{
				login: "bob", session: "r", pins: map[string][]ssh.PublicKey{"alice": {good.pub}},
			})
			mustSubscribe(t, bob, scenarioTopic, "")

			refused := []struct {
				name string
				cfg  driverConfig
			}{
				{"unsigned", driverConfig{}},
				{"hmac", driverConfig{secret: secretA}},
				{"unknown key", driverConfig{ssh: newSSHKey(t)}},
			}
			for i, c := range refused {
				c.cfg.login, c.cfg.session = "alice", fmt.Sprintf("bad%d", i)
				s := sf.start(t, f.b, c.cfg)
				wantCode(t, s.Post(scenarioTopic, text(c.name)), wire.CodeSignatureRequired)
			}
			s := sf.start(t, f.b, driverConfig{login: "alice", session: "good", ssh: good})
			if err := s.Post(scenarioTopic, text("accepted")); err != nil {
				t.Fatalf("the post by the configured key was refused: %v", err)
			}

			m := wantOne(t, "what bob received", bob.Receive(testTimeout))
			wantTier(t, m, trust.TierSigned, "")
			if m.KeySource != "pinned" {
				t.Fatalf("key source = %q, want pinned", m.KeySource)
			}
			if m.Body() != "accepted" || m.KeyFP != good.fp {
				t.Fatalf("got %q by %q, want the accepted post by %q", m.Body(), m.KeyFP, good.fp)
			}
			// the broker's own record of its check
			raw := f.ensure("bob", "raw")
			if _, err := raw.Subscribe(context.Background(), wire.SubscribeRequest{Session: "raw", Topic: scenarioTopic, From: "start"}); err != nil {
				t.Fatal(err)
			}
			reply, err := raw.Pull(context.Background(), wire.PullRequest{Session: "raw"})
			if err != nil {
				t.Fatal(err)
			}
			if len(reply.Messages) != 1 {
				t.Fatalf("the broker stored %d messages, want only the accepted one", len(reply.Messages))
			}
			if a := reply.Messages[0].Attestation; a.SigCheck != "verified" || a.KeyFP != good.fp {
				t.Fatalf("attestation = %+v, want verified with %s", a, good.fp)
			}
		})
	}
}

// TestScenarioAcceptSignedReceiver: a receiver that accepts signed messages
// only never shows an unsigned message or one by a key that is not the
// sender's, acks both, and shows the signed one.
func TestScenarioAcceptSignedReceiver(t *testing.T) {
	forEachReceiver(t, func(t *testing.T, rf factory) {
		f := newFixture(t)
		good := newSSHKey(t)
		r := rf.start(t, f.b, driverConfig{
			login: "bob", session: "r", accept: client.AcceptSigned,
			pins: map[string][]ssh.PublicKey{"alice": {good.pub}},
		})
		mustSubscribe(t, r, scenarioTopic, "")
		unsigned := apiFactory.start(t, f.b, driverConfig{login: "alice", session: "s1"})
		stranger := signingSender(t, f, "alice", "s2", newSSHKey(t))
		signed := signingSender(t, f, "alice", "s3", good)
		postAll(t, unsigned, scenarioTopic, "unsigned")
		postAll(t, stranger, scenarioTopic, "unknown key")
		postAll(t, signed, scenarioTopic, "signed")

		m := wantOne(t, "what the receiver shows", r.Receive(testTimeout))
		wantTier(t, m, trust.TierSigned, "")
		if m.Body() != "signed" {
			t.Fatalf("body = %q, want signed", m.Body())
		}
		wantBodies(t, "a second read", r.Receive(testTimeout))
		f.b.WaitDrained("bob", "r")
	})
}

// TestScenarioBothRequireSigned: a broker and a receiver that both require
// signatures, on a GitHub broker: the key published on GitHub is what the
// broker verifies and the receiver binds, and an unsigned post is refused.
func TestScenarioBothRequireSigned(t *testing.T) {
	forEachReceiver(t, func(t *testing.T, rf factory) {
		f := githubBroker(t, sshLogins, brokertest.WithConfig(func(c *broker.Config) { c.RequireSigned = true }))
		key := registerKey(t, f, "alice")
		px := newGHProxy(t, f.b)
		r := rf.start(t, f.b, driverConfig{login: "bob", session: "r", accept: client.AcceptSigned, github: px})
		mustSubscribe(t, r, scenarioTopic, "")
		plain := apiFactory.start(t, f.b, driverConfig{login: "alice", session: "plain"})
		wantCode(t, plain.Post(scenarioTopic, text("unsigned")), wire.CodeSignatureRequired)
		postAll(t, signingSender(t, f, "alice", "s1", key), scenarioTopic, "both agree")

		m := wantOne(t, "the message", r.Receive(testTimeout))
		wantTier(t, m, trust.TierSigned, "")
		if m.KeyFP != key.fp || m.KeySource != "github-signing" {
			t.Fatalf("key = %q from %q, want %q from github-signing", m.KeyFP, m.KeySource, key.fp)
		}
	})
}

// lookWhileDown returns what a surface showed while the key source of its
// receiver was failing, once it has asked the key source.
func lookWhileDown(t testing.TB, r Driver, px *ghProxy) []Received {
	t.Helper()
	switch d := r.(type) {
	case streamDriver:
		brokertest.Eventually(t, testTimeout, "the receiver to ask for the keys", func() bool { return px.calls() > 0 })
		return d.take()
	case *cliDriver:
		rs, stderr, code := d.receiveRaw()
		if code != cli.ExitFailed || !strings.Contains(stderr, "unread") {
			t.Fatalf("pull exited %d: %q, want a failure that names the message that stays unread", code, stderr)
		}
		return rs
	case *genericDriver:
		rs, more, failure := d.drainOnce()
		if len(rs) == 0 && failure == "" && !more {
			t.Fatal("a drain that consumed nothing neither failed nor said there is more")
		}
		return rs
	}
	t.Fatalf("no way to look at %T", r)
	return nil
}

// lookAfterRecovery returns what a surface shows once the key source is back
// and the receiver's clock is past its failure backoff, waiting for want
// messages where the surface pushes.
func lookAfterRecovery(t testing.TB, r Driver, want int) []Received {
	t.Helper()
	switch d := r.(type) {
	case streamDriver:
		// what the stream showed before was taken: count what comes now
		var got []Received
		brokertest.Eventually(t, testTimeout, "the held messages to be pushed", func() bool {
			got = append(got, d.take()...)
			return len(got) >= want
		})
		return got
	case *cliDriver:
		rs, stderr, code := d.receiveRaw()
		if code != cli.ExitOK {
			t.Fatalf("pull exited %d after the recovery: %s", code, stderr)
		}
		return rs
	case *genericDriver:
		rs, more, failure := d.drainOnce()
		if failure != "" || more {
			t.Fatalf("drain after the recovery: failure %q more %v", failure, more)
		}
		return rs
	}
	t.Fatalf("no way to look at %T", r)
	return nil
}

// TestScenarioGitHubFailsThenRecovers: GitHub fails for a receiver that
// accepts signed messages only. The message is not shown and not acked; when
// GitHub is back and the receiver's cache has backed off for a minute, it is
// shown, signed. Nothing is lost.
func TestScenarioGitHubFailsThenRecovers(t *testing.T) {
	for _, rf := range recovering {
		t.Run(rf.name, func(t *testing.T) { githubFailsThenRecovers(t, rf) })
	}
}

func githubFailsThenRecovers(t *testing.T, rf factory) {
	f := githubBroker(t, sshLogins)
	key := registerKey(t, f, "alice")
	marker := newSSHKey(t)
	px := newGHProxy(t, f.b)
	px.fail(503, "")
	r := rf.start(t, f.b, driverConfig{
		login: "bob", session: "r", accept: client.AcceptSigned, github: px,
		// carol's pinned key needs no GitHub: her message is the marker
		pins: map[string][]ssh.PublicKey{"carol": {marker.pub}},
	})
	mustSubscribe(t, r, scenarioTopic, "")
	postAll(t, signingSender(t, f, "alice", "s1", key), scenarioTopic, "not lost")

	got := lookWhileDown(t, r, px)
	if sd, ok := r.(streamDriver); ok {
		// A stream hands the records over one at a time: once a message
		// that came after the held one is shown, the held one was
		// examined, so what the stream showed and acked is final.
		if err := signingSender(t, f, "carol", "s1", marker).Direct("bob/r", text("marker")); err != nil {
			t.Fatal(err)
		}
		brokertest.Eventually(t, testTimeout, "the marker to be shown", func() bool {
			got = append(got, sd.take()...)
			return slices.ContainsFunc(got, func(m Received) bool { return m.Body() == "marker" })
		})
		got = slices.DeleteFunc(got, func(m Received) bool { return m.Body() == "marker" })
	}
	if len(got) != 0 {
		t.Fatalf("the receiver showed %+v while it could not check the key", got)
	}
	if c := f.b.Cursor("bob", "r", topicRef(scenarioTopic)); c != 0 {
		t.Fatalf("cursor = %d, want 0: a message that could not be checked is never acked", c)
	}

	px.heal()
	f.b.Advance(pastBackoff)
	m := wantOne(t, "after the recovery", lookAfterRecovery(t, r, 1))
	wantTier(t, m, trust.TierSigned, "")
	if m.Body() != "not lost" || m.KeyFP != key.fp {
		t.Fatalf("got %q by %q, want the held message by %q", m.Body(), m.KeyFP, key.fp)
	}
}

// topicRef is the log of a topic.
func topicRef(name string) wire.LogRef { return wire.LogRef{Kind: wire.KindTopic, Name: name} }

// inboxRef is the log of a session's direct messages.
func inboxRef(peer string) wire.LogRef { return wire.LogRef{Kind: wire.KindDirect, Name: peer} }

// TestScenarioHeldLogDoesNotStopAnotherLog: a record whose keys cannot be
// fetched holds back its own log, the records behind it included, and no
// other log of the same receiver: the topic is shown meanwhile, on every
// surface that can hold a log, and the held records come, in order, once
// GitHub is back.
func TestScenarioHeldLogDoesNotStopAnotherLog(t *testing.T) {
	forEachHolder(t, func(t *testing.T, rf factory) {
		f := githubBroker(t, sshLogins)
		aliceKey := registerKey(t, f, "alice")
		carolKey := registerKey(t, f, "carol")
		px := newGHProxy(t, f.b)
		px.fail(503, "/users/alice/")
		r := rf.start(t, f.b, driverConfig{login: "bob", session: "r", accept: client.AcceptSigned, github: px})
		mustSubscribe(t, r, scenarioTopic, "")
		alice := signingSender(t, f, "alice", "s1", aliceKey)
		carol := signingSender(t, f, "carol", "s1", carolKey)
		if err := alice.Direct("bob/r", text("held")); err != nil {
			t.Fatal(err)
		}
		if err := carol.Direct("bob/r", text("behind the held one")); err != nil {
			t.Fatal(err)
		}
		postAll(t, carol, scenarioTopic, "other log")

		var got []Received
		brokertest.Eventually(t, testTimeout, "the topic message to be shown", func() bool {
			got = append(got, lookWhileDown(t, r, px)...)
			return len(got) > 0
		})
		m := wantOne(t, "while the inbox is held", got)
		wantTier(t, m, trust.TierSigned, "")
		if m.Body() != "other log" {
			t.Fatalf("body = %q, want the topic message", m.Body())
		}
		if rf.name == genericFactory.name {
			// the generic adapter acks a batch with the next drain
			if more := lookWhileDown(t, r, px); len(more) != 0 {
				t.Fatalf("the next drain showed %+v while the inbox is held", more)
			}
		}
		f.b.WaitCursor("bob", "r", topicRef(scenarioTopic), 1)
		if c := f.b.Cursor("bob", "r", inboxRef("bob/r")); c != 0 {
			t.Fatalf("inbox cursor = %d, want 0: the held log is not acked", c)
		}

		if rf.name == cliFollowFactory.name {
			return // see recovering
		}
		px.heal()
		f.b.Advance(pastBackoff)
		after := lookAfterRecovery(t, r, 2)
		wantBodies(t, "the held log after the recovery", after, "held", "behind the held one")
		for _, m := range after {
			wantTier(t, m, trust.TierSigned, "")
		}
	})
}

// TestScenarioGitHubRefusesForGood: a GitHub that will never give a sender's
// keys (a 4xx that is no rate limit, or a list longer than one page) makes the
// sender's messages final attested: shown with the note where anything is
// accepted, dropped and acked, never held, where only signed is, so a later
// message of another sender is not delayed.
func TestScenarioGitHubRefusesForGood(t *testing.T) {
	causes := []struct {
		name  string
		prime func(f *fixture, px *ghProxy, alice *sshKey)
	}{
		{"4xx", func(_ *fixture, px *ghProxy, _ *sshKey) { px.fail(422, "/users/alice/") }},
		{"a list longer than one page", func(f *fixture, _ *ghProxy, _ *sshKey) {
			f.b.GitHub().SetKeyPageSize(1)
			for range 2 {
				f.b.GitHub().AddSigningKey("alice", newSSHKey(t).pub)
			}
		}},
	}
	for _, cause := range causes {
		for _, accept := range []client.Accept{client.AcceptAny, client.AcceptSigned} {
			name := cause.name + "/accept-any"
			if accept == client.AcceptSigned {
				name = cause.name + "/accept-signed"
			}
			t.Run(name, func(t *testing.T) {
				forEachReceiver(t, func(t *testing.T, rf factory) {
					f := githubBroker(t, sshLogins)
					aliceKey := registerKey(t, f, "alice")
					carolKey := registerKey(t, f, "carol")
					px := newGHProxy(t, f.b)
					cause.prime(f, px, aliceKey)
					r := rf.start(t, f.b, driverConfig{login: "bob", session: "r", accept: accept, github: px})
					mustSubscribe(t, r, scenarioTopic, "")
					postAll(t, signingSender(t, f, "alice", "s1", aliceKey), scenarioTopic, "refused keys")
					postAll(t, signingSender(t, f, "carol", "s1", carolKey), scenarioTopic, "good")

					got := r.Receive(testTimeout)
					if accept == client.AcceptSigned {
						wantBodies(t, "what the receiver shows", got, "good")
						wantTier(t, got[0], trust.TierSigned, "")
					} else {
						wantBodies(t, "what the receiver shows", got, "refused keys", "good")
						wantTier(t, got[0], trust.TierAttested, "asking again will not help")
						wantTier(t, got[1], trust.TierSigned, "")
					}
					// both were consumed: nothing is held back
					wantBodies(t, "a second read", r.Receive(testTimeout))
					f.b.WaitDrained("bob", "r")
				})
			})
		}
	}
}

// TestScenarioNewKeyBindsThroughMissRefresh: a key the sender added on
// GitHub after the receiver fetched the sender's keys binds when the
// receiver's entry is old enough to be asked again, and is attested, not
// known, inside the window after the fetch.
func TestScenarioNewKeyBindsThroughMissRefresh(t *testing.T) {
	for _, aged := range []bool{true, false} {
		name := "inside the window"
		if aged {
			name = "after the entry aged"
		}
		t.Run(name, func(t *testing.T) {
			// every surface: the key caches of the clients, the CLI's
			// included, run on the clock of the broker
			for _, rf := range []factory{apiFactory, cliFactory, cliFollowFactory, ccFactory, genericFactory} {
				t.Run(rf.name, func(t *testing.T) {
					f := githubBroker(t, sshLogins)
					first := registerKey(t, f, "alice")
					px := newGHProxy(t, f.b)
					r := rf.start(t, f.b, driverConfig{login: "bob", session: "r", github: px})
					mustSubscribe(t, r, scenarioTopic, "")
					postAll(t, signingSender(t, f, "alice", "s1", first), scenarioTopic, "first")
					m := wantOne(t, "the first message", r.Receive(testTimeout))
					wantTier(t, m, trust.TierSigned, "")

					added := newSSHKey(t)
					f.b.GitHub().AddSigningKey("alice", added.pub)
					if aged {
						f.b.Advance(receiverMissRefresh + time.Minute)
					}
					postAll(t, signingSender(t, f, "alice", "s2", added), scenarioTopic, "second")
					m = wantOne(t, "the second message", r.Receive(testTimeout))
					if aged {
						wantTier(t, m, trust.TierSigned, "")
						if m.KeyFP != added.fp || m.KeySource != "github-signing" {
							t.Fatalf("key = %q from %q, want %q from github-signing", m.KeyFP, m.KeySource, added.fp)
						}
						return
					}
					wantTier(t, m, trust.TierAttested, "ssh signature by a key not known for alice")
				})
			}
		})
	}
}

// TestScenarioNoProviderStaysPinsOnly: a receiver that recorded no provider
// for the broker asks nobody for keys, even when it is given a GitHub API URL:
// a signature whose math holds has no key source and is attested, until a pin
// binds the key.
//
// It runs on the CLI surfaces only: they start through cli.Dial with the
// credentials file and the environment, where the provider gate is. The api
// and adapter drivers build their verifiers in the harness and would pass
// whatever the gate did; TestDialNeverAsksGitHubWithoutTheRecord and
// TestAdapterStartLogNamesTheKeySource cover the start-up of the adapters.
func TestScenarioNoProviderStaysPinsOnly(t *testing.T) {
	for _, rf := range []factory{cliFactory, cliFollowFactory} {
		t.Run(rf.name, func(t *testing.T) { noProviderStaysPinsOnly(t, rf) })
	}
}

func noProviderStaysPinsOnly(t *testing.T, rf factory) {
	f := githubBroker(t, sshLogins)
	key := registerKey(t, f, "alice")
	px := newGHProxy(t, f.b)
	r := rf.start(t, f.b, driverConfig{login: "bob", session: "r", apiURLOnly: px, verifySSH: true})
	mustSubscribe(t, r, scenarioTopic, "")
	postAll(t, signingSender(t, f, "alice", "s1", key), scenarioTopic, "on GitHub, not pinned")

	m := wantOne(t, "the message", r.Receive(testTimeout))
	wantTier(t, m, trust.TierAttested, "ssh signature not checked here: no key source for alice")
	if m.KeyFP != key.fp {
		t.Fatalf("key_fp = %q, want %q", m.KeyFP, key.fp)
	}
	if n := px.calls(); n != 0 {
		t.Fatalf("GitHub was asked %d times by a receiver with no recorded provider", n)
	}
}
