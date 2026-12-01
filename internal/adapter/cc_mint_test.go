package adapter

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// lossyCreates is a proxy in front of a test broker for the creates of a
// minted session (session/ensure with create_only). The first one is
// answered 502, so the adapter cannot know what became of it: with
// carryFirst the broker carries it out and its answer is thrown away,
// without it the call never reaches the broker. With refuseRest every later
// create is answered 502 without reaching the broker. Everything else
// passes.
type lossyCreates struct {
	srv *httptest.Server

	mu      sync.Mutex
	creates []string // the session names of the creates, in order
}

func newLossyCreates(t testing.TB, b *brokertest.Broker, carryFirst, refuseRest bool) *lossyCreates {
	t.Helper()
	target, err := url.Parse(b.URL())
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	p := &lossyCreates{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read the request: %v", err)
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		var req wire.SessionEnsureRequest
		if r.URL.Path != wire.PathSessionEnsure || json.Unmarshal(body, &req) != nil || !req.CreateOnly {
			proxy.ServeHTTP(w, r)
			return
		}
		p.mu.Lock()
		p.creates = append(p.creates, req.Session)
		first := len(p.creates) == 1
		p.mu.Unlock()
		switch {
		case first && carryFirst:
			proxy.ServeHTTP(httptest.NewRecorder(), r)
			http.Error(w, "the answer was lost by the test", http.StatusBadGateway)
		case first, refuseRest:
			http.Error(w, "refused by the test", http.StatusBadGateway)
		default:
			proxy.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(p.srv.Close)
	return p
}

// created returns the session names of the creates so far.
func (p *lossyCreates) created() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.creates...)
}

// mintNames makes the adapter mint the given names in order, the last one
// again and again, and returns how many it has minted.
func mintNames(t testing.TB, names ...string) func() int {
	t.Helper()
	var mu sync.Mutex
	var n int
	old := mintName
	mintName = func() string {
		mu.Lock()
		defer mu.Unlock()
		i := min(n, len(names)-1)
		n++
		return names[i]
	}
	t.Cleanup(func() { mintName = old })
	return func() int {
		mu.Lock()
		defer mu.Unlock()
		return n
	}
}

// TestCC_MintedNameWhoseCreateWasNotAnswered: the create of a minted session
// reaches the broker and its answer is lost. The adapter tries the same name
// again and finds it taken. It must then tell its own session from somebody
// else's: its own it takes (a second name would leave the first session
// behind with nobody to remove it), and from one that was there before, or
// that is in use, it moves on to another name and leaves it alone.
func TestCC_MintedNameWhoseCreateWasNotAnswered(t *testing.T) {
	const first, second = "lost-answer-aaa", "other-name-bbb"
	tests := []struct {
		name string
		// before prepares the broker before the adapter starts.
		before func(t *testing.T, b *brokertest.Broker)
		// want is the session the adapter works as, minted how many names it
		// took, and firstStays whether the first name is still a session
		// after the adapter has ended.
		want       string
		minted     int
		firstStays bool
	}{
		{
			name:   "the create was carried out: the session is this run's",
			before: func(*testing.T, *brokertest.Broker) {},
			want:   first, minted: 1, firstStays: false,
		},
		{
			name: "the name was taken long before: another name",
			before: func(t *testing.T, b *brokertest.Broker) {
				ensureSession(t, b, "bob", first)
				b.Advance(time.Hour)
			},
			want: second, minted: 2, firstStays: true,
		},
		{
			name: "the name is in use: another name",
			before: func(t *testing.T, b *brokertest.Broker) {
				other := startCC(t, b, "bob", first)
				if s := other.nextSystem(); !strings.Contains(s.Content, "connected as bob/"+first) {
					t.Fatalf("announce of the adapter that holds the name = %q", s.Content)
				}
				b.WaitAttached("bob/"+first, true)
			},
			want: second, minted: 2, firstStays: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := brokertest.New(t)
			tc.before(t, b)
			minted := mintNames(t, first, second)
			proxy := newLossyCreates(t, b, true, false)
			cfg := ccCfgFor(t, b, "bob", "")
			cfg.Client.BaseURL = proxy.srv.URL
			cfg.retryMin, cfg.retryMax = time.Millisecond, 5*time.Millisecond
			h := startHost(t, newCC, cfg)
			h.Handshake()

			if s := h.nextSystem(); !strings.Contains(s.Content, "connected as bob/"+tc.want) {
				t.Fatalf("announce = %q, want bob/%s (creates: %v)", s.Content, tc.want, proxy.created())
			}
			if got := minted(); got != tc.minted {
				t.Errorf("minted %d names, want %d (creates: %v)", got, tc.minted, proxy.created())
			}
			if creates := proxy.created(); len(creates) < 2 || creates[0] != first || creates[1] != first {
				t.Errorf("creates = %v, want the same name tried again after the lost answer", creates)
			}
			if tc.firstStays {
				// the session that was somebody else's is still followed by
				// its own stream, or still there: nothing took it over
				if !sessionExists(t, b, "bob/"+first) {
					t.Fatalf("bob/%s is gone while the adapter runs", first)
				}
			}

			if err := h.closeStdin(); err != nil {
				t.Fatalf("Run = %v", err)
			}
			if got := sessionExists(t, b, "bob/"+first); got != tc.firstStays {
				t.Errorf("bob/%s on the broker after the adapter ended = %v, want %v", first, got, tc.firstStays)
			}
			if sessionExists(t, b, "bob/"+second) {
				t.Errorf("bob/%s is left on the broker after the adapter ended", second)
			}
		})
	}
}

// TestCC_MintedSessionOfAnAdapterThatNeverConnected: an adapter that ends
// while it is still trying to reach the broker removes the session a create
// made whose answer was lost, and makes none in order to find that out.
func TestCC_MintedSessionOfAnAdapterThatNeverConnected(t *testing.T) {
	const name = "lost-answer-aaa"
	tests := []struct {
		name string
		// carried says whether the first create reaches the broker.
		carried bool
	}{
		{"the create was carried out", true},
		{"the create never reached the broker", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := brokertest.New(t)
			mintNames(t, name)
			proxy := newLossyCreates(t, b, tc.carried, true)
			cfg := ccCfgFor(t, b, "bob", "")
			cfg.Client.BaseURL = proxy.srv.URL
			cfg.retryMin, cfg.retryMax = time.Millisecond, 5*time.Millisecond
			h := startHost(t, newCC, cfg)
			h.Handshake()
			brokertest.Eventually(t, testTimeout, "the adapter tries the create again", func() bool {
				return len(proxy.created()) >= 3
			})
			if got := sessionExists(t, b, "bob/"+name); got != tc.carried {
				t.Fatalf("bob/%s on the broker while the adapter tries = %v, want %v", name, got, tc.carried)
			}

			if err := h.closeStdin(); err != nil {
				t.Fatalf("Run = %v", err)
			}
			if sessionExists(t, b, "bob/"+name) {
				t.Fatalf("bob/%s is left on the broker after the adapter ended", name)
			}
			want := 0
			if tc.carried {
				want = 1
			}
			if n := strings.Count(b.Logs(), "session created"); n != want {
				t.Fatalf("the broker created %d sessions, want %d:\n%s", n, want, b.Logs())
			}
		})
	}
}
