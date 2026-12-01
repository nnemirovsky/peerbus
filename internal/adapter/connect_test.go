package adapter

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// outage is a proxy in front of a test broker that answers 502 to everything
// while down is set, as a broker that is restarting behind its proxy, and
// counts what it refused.
type outage struct {
	*faultProxy
	down    atomic.Bool
	refused atomic.Int64
}

func newOutage(t testing.TB, b *brokertest.Broker) *outage {
	t.Helper()
	o := &outage{}
	o.down.Store(true)
	o.faultProxy = newFaultProxy(t, b, func(*http.Request) bool {
		if o.down.Load() {
			o.refused.Add(1)
			return true
		}
		return false
	})
	return o
}

// waitRefused waits until the proxy has refused n requests.
func (o *outage) waitRefused(t testing.TB, n int64) {
	t.Helper()
	deadline := time.After(testTimeout)
	for o.refused.Load() < n {
		select {
		case <-deadline:
			t.Fatalf("the adapter made %d tries to reach the broker, want at least %d", o.refused.Load(), n)
		case <-time.After(time.Millisecond):
		}
	}
}

// selfOf calls bus_peers and returns the adapter's own peer name.
func selfOf(t testing.TB, h *host) string {
	t.Helper()
	var peers struct{ Self string }
	if err := json.Unmarshal(h.MustCall("bus_peers", map[string]any{}).Data, &peers); err != nil {
		t.Fatal(err)
	}
	return peers.Self
}

// TestConnect_BrokerDownAtStart: an MCP host starts its servers once. An
// adapter that starts while the broker cannot be reached must not give up: it
// answers the handshake at once, keeps trying, and works as soon as the
// broker is back, in both modes.
func TestConnect_BrokerDownAtStart(t *testing.T) {
	modes := map[string]Constructor{ModeGeneric: newGeneric, ModeCC: newCC}
	for name, ctor := range modes {
		t.Run(name, func(t *testing.T) {
			b := brokertest.New(t)
			proxy := newOutage(t, b)
			cfg := cfgFor(t, b, "bob", "work")
			cfg.Push = true
			cfg.Client.BaseURL = proxy.srv.URL
			cfg.Login = "" // nothing stored: the login is the broker's to tell
			cfg.retryMin, cfg.retryMax = time.Millisecond, 5*time.Millisecond
			h := startHost(t, ctor, cfg)

			h.Handshake()           // answered without the broker
			proxy.waitRefused(t, 3) // and the adapter keeps trying
			select {
			case err := <-h.done:
				t.Fatalf("Run ended with %v while the broker was unreachable", err)
			default:
			}

			proxy.down.Store(false)
			if self := selfOf(t, h); self != "bob/work" {
				t.Fatalf("self = %q once the broker is back, want bob/work", self)
			}
			h.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
			post(t, b, "alice", "src", "t1", "after the outage")
			if name == ModeCC {
				if p := h.nextMessage(); !strings.Contains(p.Content, "after the outage") {
					t.Fatalf("push = %q", p.Content)
				}
				return
			}
			if got := h.drain(); len(got) != 1 || !strings.Contains(got[0].Text, "after the outage") {
				t.Fatalf("drain = %+v", got)
			}
		})
	}
}

// TestConnect_ToolSaysTheBrokerIsUnreachable: a tool call made while the
// adapter has not reached the broker waits for a while and then says so, with
// the reason, instead of hanging or failing with something obscure.
func TestConnect_ToolSaysTheBrokerIsUnreachable(t *testing.T) {
	b := brokertest.New(t)
	proxy := newOutage(t, b)
	cfg := cfgFor(t, b, "bob", "work")
	cfg.Push = true
	cfg.Client.BaseURL = proxy.srv.URL
	cfg.retryMin, cfg.retryMax = time.Millisecond, 5*time.Millisecond
	cfg.connectWait = 20 * time.Millisecond
	h := startHost(t, newGeneric, cfg)
	h.Handshake()
	proxy.waitRefused(t, 1)

	for _, tool := range []string{"bus_drain", "bus_peers", "bus_topics", "bus_broadcast"} {
		r := h.Call(tool, map[string]any{"body": "x"})
		if !r.IsError || !strings.Contains(r.Text, "has not reached the broker") || !strings.Contains(r.Text, "502") {
			t.Fatalf("%s while the broker is down = %+v, want a tool error that says so", tool, r)
		}
	}
}

// TestConnect_RefusedForGoodEndsRun: an answer of the broker that will not
// change is not tried again. Run ends with it, although the host is still
// there.
func TestConnect_RefusedForGoodEndsRun(t *testing.T) {
	tests := []struct {
		name  string
		ctor  Constructor
		token string
		want  string
	}{
		{"generic, a token the broker does not know", newGeneric, strings.Repeat("unknown-token-", 3), "cannot tell who you are"},
		{"cc, a token the broker does not know", newCC, strings.Repeat("unknown-token-", 3), "cannot tell who you are"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := brokertest.New(t)
			cfg := cfgFor(t, b, "bob", "work")
			cfg.Push = true
			cfg.Client.Token = tc.token
			stdin, hold := io.Pipe()
			t.Cleanup(func() { _ = hold.Close() })
			cfg.Stdin, cfg.Stdout = stdin, io.Discard
			m, err := tc.ctor(cfg)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- m.Run(context.Background()) }()
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), tc.want) || !wire.IsCode(err, wire.CodeUnauthorized) {
					t.Fatalf("Run = %v, want %q with the broker's unauthorized", err, tc.want)
				}
			case <-time.After(testTimeout):
				t.Fatal("Run kept going with a token the broker refuses")
			}
		})
	}
}

// TestConnect_WorksAsTheLoginTheBrokerNames: the login in the credentials
// file can be out of date (a static token that was given to another login, an
// edited file). The adapter works as who the broker says the token is: with
// the stored name as its own, every direct message would be dropped as
// addressed to somebody else and every send refused as a sender mismatch.
func TestConnect_WorksAsTheLoginTheBrokerNames(t *testing.T) {
	b := brokertest.New(t)
	var logs strings.Builder
	cfg := cfgFor(t, b, "bob", "work")
	cfg.Push = true
	cfg.Login = "carol" // what the file says; the token is bob's
	cfg.Logger = logTo(&logs)
	h := startHost(t, newGeneric, cfg)
	h.Handshake()

	if self := selfOf(t, h); self != "bob/work" {
		t.Fatalf("self = %q, want bob/work", self)
	}
	sendAs(t, b, "alice", "src", wire.KindDirect, "bob/work", "a direct message", nil)
	if got := h.drain(); len(got) != 1 || !strings.Contains(got[0].Text, "| a direct message") {
		t.Fatalf("drain = %+v, want the direct message to bob/work", got)
	}
	h.MustCall("bus_broadcast", map[string]any{"body": "sent as bob"})
	h.stop()
	if !strings.Contains(logs.String(), "stored=carol") || !strings.Contains(logs.String(), "broker=bob") {
		t.Fatalf("the log does not name the stale login:\n%s", logs.String())
	}
}

// TestBus_PeersListsOnlySessionsInUse: bus_peers leaves out a session that
// nobody has used for a day. It is still on the broker until its TTL runs
// out, and an agent that reads the list would write to it and wait.
func TestBus_PeersListsOnlySessionsInUse(t *testing.T) {
	b := brokertest.New(t)
	ensureSession(t, b, "bob", "old")
	b.Advance(client.ActivePeersWindow + time.Hour)
	ensureSession(t, b, "bob", "fresh")
	alice := startGeneric(t, b, "alice", "work")

	var peers struct {
		Self  string
		Peers []wire.PeerInfo
	}
	if err := json.Unmarshal(alice.MustCall("bus_peers", map[string]any{}).Data, &peers); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range peers.Peers {
		names = append(names, p.Name)
	}
	if len(names) != 1 || names[0] != "bob/fresh" {
		t.Fatalf("peers = %v, want only bob/fresh: bob/old was last seen more than %s ago", names, client.ActivePeersWindow)
	}
	// the broker still has it
	list, err := client.New(b.URL(), b.Token("alice")).SessionList(context.Background(), wire.SessionListRequest{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range list.Sessions {
		found = found || p.Name == "bob/old"
	}
	if !found {
		t.Fatal("bob/old is gone from the broker: the test proves nothing about the filter")
	}
}
