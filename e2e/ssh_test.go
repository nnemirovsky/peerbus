//go:build e2e

package e2e

import (
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/identity/githubfake"
	"github.com/nnemirovsky/peerbus/internal/trust"
)

// newGitHubWorld starts a fake GitHub with these members of example-org and a
// broker that runs the GitHub provider against it.
func newGitHubWorld(t *testing.T, opts ...brokerOption) (*githubfake.Server, *broker) {
	t.Helper()
	gh := githubfake.New(t)
	gh.SetInterval(1)
	for i, login := range []string{"alice", "bob", "carol"} {
		gh.AddUser(login, int64(i+1), "example-org")
	}
	return gh, startBroker(t, append([]brokerOption{withGitHub(gh)}, opts...)...)
}

// TestSSHSignThroughAgent: a key made by `peerbus key init`, held only by an
// ssh-agent and registered on GitHub, signs what the CLI sends; a cc adapter
// shows it as signed with the key's fingerprint; `peerbus verify` agrees from
// fresh keys and its exit code tells signed, attested and unchecked apart.
func TestSSHSignThroughAgent(t *testing.T) {
	gh, b := newGitHubWorld(t)
	ag := startAgent(t)
	alice, fp := signingUser(t, b, gh, ag, "alice", "signer")
	bob := githubUser(t, b, gh, "bob", "receiver")
	carol := githubUser(t, b, gh, "carol", "plain")

	h := bob.startAdapter("cc")
	h.connect(bob)

	sent := alice.must("send", "--to", bob.peer(), "signed-through-the-agent")
	if !strings.Contains(sent.stdout, "(signed)") {
		t.Fatalf("send did not report a signature: %q", sent.stdout)
	}
	if ag.signs.Load() == 0 {
		t.Fatal("the agent made no signature: the CLI did not sign through it")
	}
	signedID := sentID(t, sent.stdout)

	pushed := h.waitPushes(1)
	requireTexts(t, "the cc adapter", pushed, "signed-through-the-agent")
	wantTier := "tier " + string(trust.TierSigned) + " (sshsig " + fp[:len("SHA256:")+12] + ")"
	if !strings.Contains(pushed[0].text, wantTier) {
		t.Fatalf("the push does not show %q:\n%s", wantTier, pushed[0].text)
	}

	t.Run("verify of a signed message exits 0", func(t *testing.T) {
		res := bob.run("verify", signedID)
		if res.code != 0 || !strings.Contains(res.stdout, "signed") || !strings.Contains(res.stdout, fp) {
			t.Fatalf("verify: exit %d, want 0 with the fingerprint\nstdout:\n%s\nstderr:\n%s", res.code, res.stdout, res.stderr)
		}
	})

	t.Run("verify of an unsigned message exits 1", func(t *testing.T) {
		plainID := sentID(t, carol.must("send", "--to", bob.peer(), "no-signature").stdout)
		h.waitPushes(2)
		res := bob.run("verify", plainID)
		if res.code != 1 || !strings.Contains(res.stdout, "attested") {
			t.Fatalf("verify: exit %d, want 1 and attested\nstdout:\n%s\nstderr:\n%s", res.code, res.stdout, res.stderr)
		}
	})

	t.Run("verify with keys that cannot be fetched exits 3", func(t *testing.T) {
		gh.FailNext(500)
		res := bob.run("verify", signedID)
		if res.code != 3 {
			t.Fatalf("verify while GitHub fails: exit %d, want 3\nstdout:\n%s\nstderr:\n%s", res.code, res.stdout, res.stderr)
		}
		// and it works again once GitHub does
		if res := bob.run("verify", signedID); res.code != 0 {
			t.Fatalf("verify after GitHub recovered: exit %d\nstderr:\n%s", res.code, res.stderr)
		}
	})
	h.stop()
}

// TestSSHRequireSigned: a broker started with PEERBUS_REQUIRE_SIGNED refuses a
// post without a signature of a key of the sender, and accepts one with it.
func TestSSHRequireSigned(t *testing.T) {
	gh, b := newGitHubWorld(t, withEnv("PEERBUS_REQUIRE_SIGNED", "1"))
	ag := startAgent(t)
	alice, _ := signingUser(t, b, gh, ag, "alice", "signer")
	bob := githubUser(t, b, gh, "bob", "receiver")
	carol := githubUser(t, b, gh, "carol", "plain")

	res := carol.run("send", "--to", bob.peer(), "unsigned-refused")
	if res.code == 0 || !strings.Contains(res.stderr, "requires an ssh signature") {
		t.Fatalf("an unsigned send: exit %d, want a refusal naming the requirement\nstdout:\n%s\nstderr:\n%s", res.code, res.stdout, res.stderr)
	}
	alice.must("send", "--to", bob.peer(), "signed-accepted")

	got := bob.pull()
	requireTexts(t, "the receiver", got, "signed-accepted")
	if got[0].tier != string(trust.TierSigned) {
		t.Fatalf("the accepted message has tier %q, want signed", got[0].tier)
	}
}

// TestSSHTamperedRecord: a signed record edited in the broker's database is
// dropped by a receiver and `peerbus verify` calls it invalid.
func TestSSHTamperedRecord(t *testing.T) {
	gh, b := newGitHubWorld(t)
	ag := startAgent(t)
	alice, _ := signingUser(t, b, gh, ag, "alice", "signer")
	bob := githubUser(t, b, gh, "bob", "receiver")

	tamperedID := sentID(t, alice.must("send", "--to", bob.peer(), "genuine-one").stdout)
	alice.must("send", "--to", bob.peer(), "genuine-two")

	b.stop()
	tamperPayload(t, b.db, "genuine-one", "forged-one!")
	b.launch()

	res := bob.must("pull", "--json")
	got := parsePulled(t, res.stdout)
	requireTexts(t, "the receiver after the tampering", got, "genuine-two")
	if got[0].tier != string(trust.TierSigned) {
		t.Fatalf("the intact message has tier %q, want signed", got[0].tier)
	}
	if strings.Contains(res.stdout, "forged-one") || !strings.Contains(res.stderr, "dropped 1 invalid message") {
		t.Fatalf("the forged record was not dropped\nstdout:\n%s\nstderr:\n%s", res.stdout, res.stderr)
	}

	v := bob.run("verify", tamperedID)
	if v.code != 1 || !strings.Contains(v.stderr, "invalid") || strings.Contains(v.stdout, "forged-one") {
		t.Fatalf("verify of the forged record: exit %d, want 1 and invalid\nstdout:\n%s\nstderr:\n%s", v.code, v.stdout, v.stderr)
	}
}
