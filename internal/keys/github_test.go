package keys_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity/githubfake"
	"github.com/nnemirovsky/peerbus/internal/keys"
	"golang.org/x/crypto/ssh"
)

const timeout = 10 * time.Second

// lookup runs one lookup of login against r.
func lookup(t *testing.T, r keys.Resolver, login string) (keys.Set, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return r.Keys(ctx, login, "")
}

// fingerprints returns the fingerprints of set in order, with their sources.
func fingerprints(set keys.Set) []string {
	var out []string
	for _, k := range set.Keys {
		fp := ssh.FingerprintSHA256(k)
		out = append(out, fp+" "+string(set.Source[fp]))
	}
	return out
}

func fpSource(k ssh.PublicKey, src keys.Source) string {
	return ssh.FingerprintSHA256(k) + " " + string(src)
}

func newFake(t *testing.T) (*githubfake.Server, *keys.GitHub) {
	t.Helper()
	fake := githubfake.New(t)
	fake.AddUser("Alice", 1)
	return fake, &keys.GitHub{APIURL: fake.URL()}
}

func TestGitHubLists(t *testing.T) {
	signA, signB, authA := newKey(t), newKey(t), newKey(t)
	tests := []struct {
		name  string
		setup func(*githubfake.Server)
		want  []string
	}{
		{"signing keys win over authentication keys", func(f *githubfake.Server) {
			f.AddSigningKey("alice", signA)
			f.AddSigningKey("alice", signB)
			f.AddAuthKey("alice", authA)
		}, []string{fpSource(signA, keys.SourceGitHubSigning), fpSource(signB, keys.SourceGitHubSigning)}},
		{"authentication keys when there is no signing key", func(f *githubfake.Server) {
			f.AddAuthKey("alice", authA)
		}, []string{fpSource(authA, keys.SourceGitHubAuth)}},
		{"no keys at all", func(*githubfake.Server) {}, nil},
		{"a removed signing key falls back", func(f *githubfake.Server) {
			f.AddSigningKey("alice", signA)
			f.AddAuthKey("alice", authA)
			f.RemoveKey("alice", signA)
		}, []string{fpSource(authA, keys.SourceGitHubAuth)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake, gh := newFake(t)
			tt.setup(fake)
			set, err := lookup(t, gh, "ALICE")
			if err != nil {
				t.Fatal(err)
			}
			if got := fingerprints(set); !slices.Equal(got, tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestGitHubFallbackOnlyOnEmptySigningList(t *testing.T) {
	t.Run("signing keys present: the authentication list is not asked", func(t *testing.T) {
		fake, gh := newFake(t)
		fake.AddSigningKey("alice", newKey(t))
		fake.AddAuthKey("alice", newKey(t))
		if _, err := lookup(t, gh, "alice"); err != nil {
			t.Fatal(err)
		}
		if got := fake.Requests(); !slices.Equal(got, []string{"GET /users/alice/ssh_signing_keys"}) {
			t.Fatalf("requests = %v", got)
		}
	})
	t.Run("empty signing list: the authentication list is asked", func(t *testing.T) {
		fake, gh := newFake(t)
		fake.AddAuthKey("alice", newKey(t))
		if _, err := lookup(t, gh, "alice"); err != nil {
			t.Fatal(err)
		}
		want := []string{"GET /users/alice/ssh_signing_keys", "GET /users/alice/keys"}
		if got := fake.Requests(); !slices.Equal(got, want) {
			t.Fatalf("requests = %v", got)
		}
	})
	t.Run("a failed signing request never falls back", func(t *testing.T) {
		fake, gh := newFake(t)
		fake.AddAuthKey("alice", newKey(t))
		fake.FailNextAt("/users/alice/ssh_signing_keys", http.StatusServiceUnavailable)
		set, err := lookup(t, gh, "alice")
		if err == nil || len(set.Keys) != 0 {
			t.Fatalf("got %v, %v; want an error and no keys", fingerprints(set), err)
		}
		if got := fake.Requests(); !slices.Equal(got, []string{"GET /users/alice/ssh_signing_keys"}) {
			t.Fatalf("requests = %v", got)
		}
	})
	t.Run("a failed authentication list fails the lookup", func(t *testing.T) {
		fake, gh := newFake(t)
		fake.FailNextAt("/users/alice/keys", http.StatusBadGateway)
		if _, err := lookup(t, gh, "alice"); err == nil {
			t.Fatal("no error")
		}
	})
}

func TestGitHubNotFoundIsEmpty(t *testing.T) {
	fake, gh := newFake(t)
	set, err := lookup(t, gh, "nobody")
	if err != nil || len(set.Keys) != 0 {
		t.Fatalf("got %v, %v; want an empty set", fingerprints(set), err)
	}
	// A 404 on the signing list is final: the authentication list is not
	// asked.
	if got := fake.Requests(); !slices.Equal(got, []string{"GET /users/nobody/ssh_signing_keys"}) {
		t.Fatalf("requests = %v", got)
	}
}

// TestGitHubFallbackDecidedByTheListedEntries checks that the authentication
// keys are taken only when GitHub listed no signing key at all, not when the
// signing keys it listed failed to parse or its answer was not a list.
func TestGitHubFallbackDecidedByTheListedEntries(t *testing.T) {
	auth := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(newKey(t))))
	tests := []struct {
		name    string
		signing string
		wantErr bool
	}{
		{"every listed signing key is skipped", `[{"id":1,"key":"ssh-ed25519 not-base64"},{"id":2,"key":"sk-future-key AAAA"}]`, false},
		{"a signing list of null", `null`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var mu sync.Mutex
			var paths []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				paths = append(paths, r.URL.Path)
				mu.Unlock()
				if strings.HasSuffix(r.URL.Path, "/ssh_signing_keys") {
					_, _ = w.Write([]byte(tt.signing))
					return
				}
				_, _ = fmt.Fprintf(w, `[{"id":9,"key":%q}]`, auth)
			}))
			t.Cleanup(srv.Close)
			set, err := lookup(t, &keys.GitHub{APIURL: srv.URL}, "alice")
			if (err != nil) != tt.wantErr || len(set.Keys) != 0 {
				t.Fatalf("got %v, %v; want no keys (error %v)", fingerprints(set), err, tt.wantErr)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(paths, []string{"/users/alice/ssh_signing_keys"}) {
				t.Fatalf("requests = %v, want the signing list only", paths)
			}
		})
	}
}

func TestGitHubInvalidLoginIsEmptyWithoutARequest(t *testing.T) {
	fake, gh := newFake(t)
	set, err := lookup(t, gh, "../alice")
	if err != nil || len(set.Keys) != 0 {
		t.Fatalf("got %v, %v", fingerprints(set), err)
	}
	if got := fake.Requests(); len(got) != 0 {
		t.Fatalf("requests = %v", got)
	}
}

func TestGitHubPagination(t *testing.T) {
	fake, gh := newFake(t)
	var want []string
	for range 5 {
		k := newKey(t)
		fake.AddSigningKey("alice", k)
		want = append(want, fpSource(k, keys.SourceGitHubSigning))
	}
	fake.SetKeyPageSize(2)
	set, err := lookup(t, gh, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if got := fingerprints(set); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if n := len(fake.Requests()); n != 3 {
		t.Fatalf("%d requests, want 3 pages", n)
	}
}

func TestGitHubFailureOnPage2GivesNoPartialSet(t *testing.T) {
	fake, _ := newFake(t)
	for range 3 {
		fake.AddSigningKey("alice", newKey(t))
	}
	fake.SetKeyPageSize(2)
	fake.AddSigningKey("alice", newKey(t))
	// The first request is page 1; fail the second one.
	var mu sync.Mutex
	count := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		count++
		n := count
		mu.Unlock()
		if n == 2 {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		proxy(w, r, fake.URL())
	}))
	t.Cleanup(srv.Close)
	set, err := lookup(t, &keys.GitHub{APIURL: srv.URL}, "alice")
	if err == nil || len(set.Keys) != 0 {
		t.Fatalf("got %v, %v; want an error and no keys", fingerprints(set), err)
	}
}

// proxy forwards r to the fake at target and rewrites the Link header to the
// address of the proxy, so that a follow-up request comes back through it.
func proxy(w http.ResponseWriter, r *http.Request, target string) {
	resp, err := http.Get(target + r.URL.RequestURI()) //nolint:noctx // a test double
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if link := resp.Header.Get("Link"); link != "" {
		w.Header().Set("Link", strings.ReplaceAll(link, target, "http://"+r.Host))
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func TestGitHubRefusals(t *testing.T) {
	key := newKey(t)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	tests := []struct {
		name    string
		handler func(other string) http.HandlerFunc
	}{
		{"a next link to another host", func(other string) http.HandlerFunc {
			return func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Link", `<`+other+`/users/alice/ssh_signing_keys?page=2>; rel="next"`)
				_, _ = fmt.Fprintf(w, `[{"id":1,"key":%q}]`, line)
			}
		}},
		{"a redirect", func(other string) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, other+r.URL.Path, http.StatusFound)
			}
		}},
		{"an oversized reply", func(string) http.HandlerFunc {
			return func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("[" + strings.Repeat(" ", 2<<20) + "]"))
			}
		}},
		{"a reply that is not a list", func(string) http.HandlerFunc {
			return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"message":"hi"}`)) }
		}},
		{"a reply of null", func(string) http.HandlerFunc {
			return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`null`)) }
		}},
		{"a forbidden answer", func(string) http.HandlerFunc {
			return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var otherHits int
			var mu sync.Mutex
			other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				mu.Lock()
				otherHits++
				mu.Unlock()
				_, _ = fmt.Fprintf(w, `[{"id":1,"key":%q}]`, line)
			}))
			t.Cleanup(other.Close)
			srv := httptest.NewServer(tt.handler(other.URL))
			t.Cleanup(srv.Close)
			set, err := lookup(t, &keys.GitHub{APIURL: srv.URL}, "alice")
			if err == nil || len(set.Keys) != 0 {
				t.Fatalf("got %v, %v; want an error and no keys", fingerprints(set), err)
			}
			mu.Lock()
			defer mu.Unlock()
			if otherHits != 0 {
				t.Fatalf("the other host was asked %d times", otherHits)
			}
		})
	}
}

func TestGitHubPageCap(t *testing.T) {
	var mu sync.Mutex
	hits := 0
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		w.Header().Set("Link", `<`+srv.URL+r.URL.Path+`?page=next>; rel="next"`)
		_, _ = w.Write([]byte("[]"))
	}))
	t.Cleanup(srv.Close)
	_, err := lookup(t, &keys.GitHub{APIURL: srv.URL}, "alice")
	if err == nil {
		t.Fatal("no error for an endless list")
	}
	if !errors.Is(err, keys.ErrLookupFinal) {
		t.Fatalf("err = %v, want ErrLookupFinal: asking again reads the same pages", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if hits != 10 {
		t.Fatalf("%d requests, want exactly 10 pages", hits)
	}
}

// TestGitHubFailureIsFinalOnlyWhenAskingAgainCannotHelp: a refusal that is no
// rate limit is final (ErrLookupFinal); a rate limit, a server error, a
// timeout status and a redirect can change and are not.
func TestGitHubFailureIsFinalOnlyWhenAskingAgainCannotHelp(t *testing.T) {
	for _, tt := range []struct {
		name    string
		status  int
		headers map[string]string
		body    string
		final   bool
		token   string
		refused bool
	}{
		{"401", http.StatusUnauthorized, nil, "", true, "", false},
		{"403 without a rate limit", http.StatusForbidden, nil, `{"message":"Must have admin rights"}`, true, "", false},
		{"410", http.StatusGone, nil, "", true, "", false},
		{"422", http.StatusUnprocessableEntity, nil, "", true, "", false},
		{"403 rate limit by header", http.StatusForbidden, map[string]string{"X-RateLimit-Remaining": "0"}, "", false, "", false},
		{"403 secondary rate limit", http.StatusForbidden, nil, `{"message":"You have exceeded a secondary rate limit."}`, false, "", false},
		{"429 without headers", http.StatusTooManyRequests, nil, "", false, "", false},
		{"407", http.StatusProxyAuthRequired, nil, "", false, "", false},
		{"408", http.StatusRequestTimeout, nil, "", false, "", false},
		{"500", http.StatusInternalServerError, nil, "", false, "", false},
		{"503", http.StatusServiceUnavailable, nil, "", false, "", false},
		{"302", http.StatusFound, map[string]string{"Location": "/elsewhere"}, "", false, "", false},
		// With a token, a 401 or a plain 403 is about the token, which the
		// operator can fix: not final.
		{"401 with a token", http.StatusUnauthorized, nil, `{"message":"Bad credentials"}`, false, "ghp_expired", true},
		{"403 with a token", http.StatusForbidden, nil, `{"message":"Resource not accessible"}`, false, "ghp_narrow", true},
		{"403 rate limit with a token", http.StatusForbidden, map[string]string{"X-RateLimit-Remaining": "0"}, "", false, "ghp_busy", false},
		{"410 with a token", http.StatusGone, nil, "", true, "ghp_fine", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				for k, v := range tt.headers {
					w.Header().Set(k, v)
				}
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer srv.Close()
			_, err := lookup(t, &keys.GitHub{APIURL: srv.URL, Token: tt.token}, "alice")
			if err == nil || errors.Is(err, keys.ErrNoSource) {
				t.Fatalf("err = %v, want a failed lookup", err)
			}
			if got := errors.Is(err, keys.ErrLookupFinal); got != tt.final {
				t.Fatalf("err = %v: final %v, want %v", err, got, tt.final)
			}
			if got := errors.Is(err, keys.ErrTokenRefused); got != tt.refused {
				t.Fatalf("err = %v: token refused %v, want %v", err, got, tt.refused)
			}
		})
	}
}

func TestGitHubSkipsUnparsableEntries(t *testing.T) {
	good := newKey(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `[{"id":1,"key":"ssh-ed25519 not-base64"},{"id":2,"key":""},{"id":3,"key":%q}]`,
			strings.TrimSpace(string(ssh.MarshalAuthorizedKey(good))))
	}))
	t.Cleanup(srv.Close)
	set, err := lookup(t, &keys.GitHub{APIURL: srv.URL}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := fingerprints(set), []string{fpSource(good, keys.SourceGitHubSigning)}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestGitHubAuthorizationHeader(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Get("Authorization"))
		mu.Unlock()
		_, _ = w.Write([]byte("[]"))
	}))
	t.Cleanup(srv.Close)
	tests := []struct {
		name, token, want string
	}{
		{"no token, no header", "", ""},
		{"a token is sent", "ghs_example", "Bearer ghs_example"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mu.Lock()
			seen = nil
			mu.Unlock()
			if _, err := lookup(t, &keys.GitHub{APIURL: srv.URL, Token: tt.token}, "alice"); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(seen) == 0 {
				t.Fatal("no request")
			}
			for _, h := range seen {
				if h != tt.want {
					t.Fatalf("Authorization = %q, want %q", h, tt.want)
				}
			}
		})
	}
}

func TestGitHubErrorsDoNotLeakTheURLOrToken(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	_, err := lookup(t, &keys.GitHub{APIURL: url, Token: "ghs_secret"}, "alice")
	if err == nil {
		t.Fatal("no error against a closed server")
	}
	if strings.Contains(err.Error(), "ghs_secret") {
		t.Fatalf("the error leaks the token: %v", err)
	}
}

func TestGitHubContextCancel(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-block }))
	t.Cleanup(func() { close(block); srv.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := (&keys.GitHub{APIURL: srv.URL}).Keys(ctx, "alice", "")
	if err == nil || errors.Is(err, keys.ErrNoSource) {
		t.Fatalf("err = %v, want a failed lookup", err)
	}
}

func TestGitHubRateLimitIsNamed(t *testing.T) {
	reset := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	tests := []struct {
		name    string
		status  int
		headers map[string]string
		want    string
	}{
		{
			"403 with a reset time", http.StatusForbidden,
			map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": fmt.Sprint(reset.Unix())},
			"rate limited by GitHub until 03:04:05 UTC",
		},
		{
			"429 with retry-after", http.StatusTooManyRequests,
			map[string]string{"Retry-After": "42"},
			"retry in 42 seconds",
		},
		{"403 without a rate-limit header", http.StatusForbidden, nil, "answered 403"},
		{"429 without a header", http.StatusTooManyRequests, nil, "rate limited by GitHub"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				for k, v := range tt.headers {
					w.Header().Set(k, v)
				}
				w.WriteHeader(tt.status)
			}))
			defer srv.Close()
			_, err := lookup(t, &keys.GitHub{APIURL: srv.URL}, "alice")
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want one containing %q", err, tt.want)
			}
		})
	}
}
