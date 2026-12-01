package identity

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

// Test tokens of at least MinStaticTokenLen characters.
const (
	aliceToken = "alice-token-0123456789abcdef0123456789"
	bobToken   = "bob-token-0123456789abcdef0123456789ab"
)

func TestParseStaticTokens(t *testing.T) {
	exact := strings.Repeat("x", MinStaticTokenLen)
	cases := []struct {
		name string
		in   string
		want map[string]string
	}{
		{"one entry", "alice:" + aliceToken, map[string]string{"alice": aliceToken}},
		{
			"two entries",
			"alice:" + aliceToken + ",bob:" + bobToken,
			map[string]string{"alice": aliceToken, "bob": bobToken},
		},
		{
			"whitespace around entries and empty entries",
			" alice:" + aliceToken + " ,\n\tbob:" + bobToken + ", ,",
			map[string]string{"alice": aliceToken, "bob": bobToken},
		},
		{"login is lowercased", "Alice:" + aliceToken, map[string]string{"alice": aliceToken}},
		{"token of exactly the minimum length", "alice:" + exact, map[string]string{"alice": exact}},
		{
			"the token keeps its case and its colons",
			"alice:AbC:" + aliceToken,
			map[string]string{"alice": "AbC:" + aliceToken},
		},
		{
			"longest login",
			strings.Repeat("a", wire.MaxLoginLen) + ":" + aliceToken,
			map[string]string{strings.Repeat("a", wire.MaxLoginLen): aliceToken},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseStaticTokens(tc.in)
			if err != nil {
				t.Fatalf("ParseStaticTokens: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ParseStaticTokens = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestParseStaticTokensErrors(t *testing.T) {
	short := strings.Repeat("x", MinStaticTokenLen-1)
	cases := []struct {
		name    string
		in      string
		wantErr string
	}{
		{"empty", "", "no login:token entry"},
		{"only separators", " , ,", "no login:token entry"},
		{"no colon", aliceToken, "entry 1: want login:token"},
		{"empty login", ":" + aliceToken, "entry 1: the login must match"},
		{"login with a space", "alice smith:" + aliceToken, "entry 1: the login must match"},
		{"login with a slash", "alice/laptop:" + aliceToken, "entry 1: the login must match"},
		{
			"login too long",
			strings.Repeat("a", wire.MaxLoginLen+1) + ":" + aliceToken,
			"entry 1: the login must match",
		},
		{"empty token", "alice:", "entry 1: the token is shorter than 32"},
		{"short token", "alice:" + short, "entry 1: the token is shorter than 32"},
		{
			"short token in the second entry",
			"alice:" + aliceToken + ",bob:" + short,
			"entry 2: the token is shorter than 32",
		},
		{
			"the position skips empty entries",
			",alice:" + aliceToken + ", ,bob:" + short,
			"entry 2: the token is shorter than 32",
		},
		{"token with a space", "alice:" + aliceToken + " tail", "entry 1: the token must be printable ASCII"},
		{"token with a tab", "alice:" + aliceToken + "\ttail", "entry 1: the token must be printable ASCII"},
		{"token with a non-ASCII character", "alice:" + aliceToken + "é", "entry 1: the token must be printable ASCII"},
		{
			"duplicate login",
			"alice:" + aliceToken + ",alice:" + bobToken,
			"entries 1 and 2 name the same login",
		},
		{
			"duplicate login in another case",
			"alice:" + aliceToken + ",bob:" + bobToken + ",ALICE:" + strings.Repeat("y", MinStaticTokenLen),
			"entries 1 and 3 name the same login",
		},
		{
			"duplicate token",
			"alice:" + aliceToken + ",bob:" + aliceToken,
			"entries 1 and 2 share one token",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseStaticTokens(tc.in)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ParseStaticTokens error = %v, want one containing %q", err, tc.wantErr)
			}
			if got != nil {
				t.Fatalf("ParseStaticTokens returned %v next to an error", got)
			}
		})
	}
}

// TestParseStaticTokensErrorsHoldNoSecret checks that no error repeats a
// piece of the configuration: a mistyped entry can hold a token in any
// position, the login's included.
func TestParseStaticTokensErrorsHoldNoSecret(t *testing.T) {
	// A recognisable value that is a valid token and, at 39 characters, also
	// passes for a login.
	secret := "canary-" + strings.Repeat("x", MinStaticTokenLen)
	short := secret[:MinStaticTokenLen-1]
	inputs := map[string]string{
		"bare token":                 secret,
		"token where the login goes": secret + ":alice",
		"token too long for a login": secret + secret + ":alice",
		"short token":                "alice:" + short,
		"unprintable token":          "alice:" + secret + " " + secret,
		"duplicate login":            "alice:" + secret + ",alice:" + secret + "2",
		"duplicate token":            "alice:" + secret + ",bob:" + secret,
		"second entry broken":        "alice:" + secret + ",bob",
	}
	for name, in := range inputs {
		t.Run(name, func(t *testing.T) {
			_, err := ParseStaticTokens(in)
			if err == nil {
				t.Fatal("ParseStaticTokens accepted a broken configuration")
			}
			for _, leak := range []string{secret, short, "canary", "alice", "bob"} {
				if strings.Contains(err.Error(), leak) {
					t.Fatalf("the error repeats %q from the configuration: %v", leak, err)
				}
			}
		})
	}
}

func TestStaticProvider(t *testing.T) {
	tokens, err := ParseStaticTokens("Alice:" + aliceToken + ",bob:" + bobToken)
	if err != nil {
		t.Fatalf("ParseStaticTokens: %v", err)
	}
	p := NewStatic(tokens)

	if p.Name() != ProviderStatic {
		t.Fatalf("Name = %q, want %q", p.Name(), ProviderStatic)
	}

	cases := []struct {
		name    string
		id      Identity
		allowed bool
	}{
		{"configured login", Identity{Login: "alice", Provider: ProviderStatic, Subject: "alice", Via: ViaStatic}, true},
		{"second configured login", Identity{Login: "bob"}, true},
		{"configured login in another case", Identity{Login: "BOB"}, true},
		{"login that is not configured", Identity{Login: "carol", Provider: ProviderStatic, Via: ViaStatic}, false},
		{"prefix of a configured login", Identity{Login: "ali"}, false},
		{"empty login", Identity{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := p.Allowed(tc.id)
			if tc.allowed {
				if err != nil {
					t.Fatalf("Allowed: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrNotAllowed) {
				t.Fatalf("Allowed error = %v, want ErrNotAllowed", err)
			}
		})
	}
}

func TestStaticHashes(t *testing.T) {
	p := NewStatic(map[string]string{"alice": aliceToken, "Bob": bobToken})

	want := map[string]string{"alice": HashToken(aliceToken), "bob": HashToken(bobToken)}
	got := p.Hashes()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Hashes = %v, want %v", got, want)
	}
	for login, hash := range got {
		if hash == aliceToken || hash == bobToken {
			t.Fatalf("Hashes holds the token of %q itself", login)
		}
	}

	// The map is a copy: changing it does not change the provider.
	delete(got, "alice")
	got["carol"] = "0000"
	if again := p.Hashes(); !reflect.DeepEqual(again, want) {
		t.Fatalf("Hashes after the caller changed its copy = %v, want %v", again, want)
	}
	if err := p.Allowed(Identity{Login: "alice"}); err != nil {
		t.Fatalf("Allowed(alice) after the caller changed its copy: %v", err)
	}
	if err := p.Allowed(Identity{Login: "carol"}); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("Allowed(carol) error = %v, want ErrNotAllowed", err)
	}
}

// TestStaticEmpty checks a provider without any login: it is usable and
// allows nobody.
func TestStaticEmpty(t *testing.T) {
	p := NewStatic(nil)
	if err := p.Allowed(Identity{Login: "alice"}); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("Allowed error = %v, want ErrNotAllowed", err)
	}
	if got := p.Hashes(); len(got) != 0 {
		t.Fatalf("Hashes = %v, want it empty", got)
	}
}
