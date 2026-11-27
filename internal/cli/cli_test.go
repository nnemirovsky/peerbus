package cli

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// TestRunDispatch: no command and an unknown command exit 2, a known one is
// found, and Handles and Usage agree with the table.
func TestRunDispatch(t *testing.T) {
	env := newCLIEnv(t)
	if r := runCLI(t, env); r.code != 2 || !strings.Contains(r.stderr, "a command is required") {
		t.Fatalf("no command: %+v", r)
	}
	if r := runCLI(t, env, "frobnicate"); r.code != 2 || !strings.Contains(r.stderr, `unknown command "frobnicate"`) {
		t.Fatalf("unknown command: %+v", r)
	}
	if r := runCLI(t, env, "status", "-h"); r.code != 0 || !strings.Contains(r.stderr, "usage: peerbus status") {
		t.Fatalf("status -h: %+v", r)
	}
	var usage bytes.Buffer
	Usage(&usage)
	for _, c := range commands() {
		if !Handles(c.name) {
			t.Errorf("Handles(%q) = false", c.name)
		}
		if !strings.Contains(usage.String(), c.usage) {
			t.Errorf("Usage lacks %q", c.usage)
		}
	}
	if Handles("serve") {
		t.Error("Handles(serve) = true: serve is not a client command")
	}
}

// TestRunErrorsAreOneLine: errors print as "peerbus: <message>" and a
// configuration error exits 2.
func TestRunErrorsAreOneLine(t *testing.T) {
	env := newCLIEnv(t)
	if err := writeFile(env.configDir(), credentialsFile, "{broken"); err != nil {
		t.Fatal(err)
	}
	r := runCLI(t, env, "logout").wantCode(t, 2)
	if !strings.HasPrefix(r.stderr, "peerbus: ") || strings.Count(strings.TrimSpace(r.stderr), "\n") != 0 {
		t.Fatalf("stderr = %q", r.stderr)
	}
}

// TestConnectNeedsAddressAndToken: the shared helper says what is missing
// and exits 2.
func TestConnectNeedsAddressAndToken(t *testing.T) {
	env := newCLIEnv(t)
	a := &app{env: Env{Stderr: io.Discard, Getenv: func(k string) string { return env.vars[k] }, Cwd: env.cwd}}
	if _, err := a.connect(); err == nil || !strings.Contains(err.Error(), "no broker address") || a.report(err) != 2 {
		t.Fatalf("connect without an address: %v", err)
	}
	env.set(EnvURL, "http://broker.example")
	if _, err := a.connect(); err == nil || !strings.Contains(err.Error(), "not logged in") || a.report(err) != 2 {
		t.Fatalf("connect without a token: %v", err)
	}
	env.set(EnvToken, "t")
	c, err := a.connect()
	if err != nil {
		t.Fatal(err)
	}
	if c.client.BaseURL != "http://broker.example" || c.client.Token != "t" {
		t.Fatalf("client = %+v", c.client)
	}
	if _, err := c.session(); err == nil || !strings.Contains(err.Error(), "peerbus session use NAME") || a.report(err) != 2 {
		t.Fatalf("session without one: %v", err)
	}
}

// connected returns a conn for alice with the session laptop, over a real
// broker, with the given HMAC secret ("" for none).
func connected(t *testing.T, secret string) (*conn, *brokertest.Broker) {
	t.Helper()
	b := brokertest.New(t)
	env := newCLIEnv(t)
	env.set(EnvURL, b.URL())
	env.set(EnvToken, b.Token("alice"))
	env.set(EnvSession, "laptop")
	if secret != "" {
		env.set(EnvHMACSecret, secret)
	}
	a := &app{env: Env{Stderr: &bytes.Buffer{}, Getenv: func(k string) string { return env.vars[k] }, Cwd: env.cwd, Now: env.clock.Now}}
	c, err := a.connect()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.client.SessionEnsure(context.Background(), wire.SessionEnsureRequest{Session: "laptop"}); err != nil {
		t.Fatal(err)
	}
	return c, b
}

// TestSenderAndReceiverHelpers: the Sender names the caller and signs when a
// secret is configured, and the Receiver has the caller as Self and verifies
// with the same secret, so a message sent by one is signed for the other.
func TestSenderAndReceiverHelpers(t *testing.T) {
	for _, tt := range []struct {
		name   string
		secret string
		tier   trust.Tier
	}{
		{"unsigned", "", trust.TierAttested},
		{"signed", secret32, trust.TierSigned},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, _ := connected(t, tt.secret)
			ctx := context.Background()
			s, err := c.sender(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if s.Peer != "alice/laptop" || s.Session != "laptop" || (s.Signer != nil) != (tt.secret != "") {
				t.Fatalf("sender = %+v", s)
			}
			reply, err := s.Send(ctx, wire.KindTopic, "notes", []byte(`{"text":"hello"}`))
			if err != nil {
				t.Fatal(err)
			}
			rec, err := c.client.MessageGet(ctx, wire.MessageGetRequest{ID: reply.ID})
			if err != nil {
				t.Fatal(err)
			}

			r, err := c.receiver(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if r.Self != "alice/laptop" || len(r.Verifiers) != map[bool]int{true: 1, false: 0}[tt.secret != ""] {
				t.Fatalf("receiver = %+v", r)
			}
			// Self is alice/laptop: classify the record as a receiver would.
			surfaced, _ := r.Filter([]wire.Message{rec})
			if len(surfaced) != 1 || surfaced[0].Tier != tt.tier {
				t.Fatalf("surfaced = %+v, want one %s message", surfaced, tt.tier)
			}
		})
	}
}

// TestPeerUsesTheLoginOfTheCredentials: the login stored next to a token is
// used without a call; with a token from elsewhere the broker is asked.
func TestPeerUsesTheLoginOfTheCredentials(t *testing.T) {
	c, _ := connected(t, "")
	c.client.BaseURL = "http://127.0.0.1:1" // nothing answers: a call would fail
	c.r.Login = "carol"
	peer, err := c.peer(context.Background())
	if err != nil || peer != "carol/laptop" {
		t.Fatalf("peer = %q, %v", peer, err)
	}
	c.r.Login = ""
	if _, err := c.peer(context.Background()); err == nil || !strings.Contains(err.Error(), "cannot tell who you are") {
		t.Fatalf("peer without a login and without a broker: %v", err)
	}
}

// TestHelpersRefuseAShortSecret: a secret that slipped past resolution is a
// configuration error, never a silently unsigned message.
func TestHelpersRefuseAShortSecret(t *testing.T) {
	c, _ := connected(t, "")
	c.r.HMACSecret = "short"
	if _, err := c.sender(context.Background()); err == nil || c.a.report(err) != 2 {
		t.Fatalf("sender: %v", err)
	}
	if _, err := c.receiver(context.Background()); err == nil || c.a.report(err) != 2 {
		t.Fatalf("receiver: %v", err)
	}
}
