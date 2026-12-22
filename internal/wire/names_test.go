package wire

import (
	"errors"
	"strings"
	"testing"
)

// checkValidator runs one validator over its accept and reject tables. Every
// rejection must wrap ErrInvalidName.
func checkValidator(t *testing.T, validate func(string) error, accept, reject []string) {
	t.Helper()
	for _, s := range accept {
		if err := validate(s); err != nil {
			t.Errorf("%q rejected: %v", s, err)
		}
	}
	for _, s := range reject {
		err := validate(s)
		if err == nil {
			t.Errorf("%q accepted, want a rejection", s)
			continue
		}
		if !errors.Is(err, ErrInvalidName) {
			t.Errorf("%q: error %v does not wrap ErrInvalidName", s, err)
		}
	}
}

func TestValidateLogin(t *testing.T) {
	checkValidator(t, ValidateLogin,
		[]string{"a", "alice", "Alice-B", "a-1", "0", "-", "al.ice", "al_ice", "a.", "a..b", "a_", strings.Repeat("a", 39), "a" + strings.Repeat(".", 38)},
		[]string{
			"", strings.Repeat("a", 40), ".", "..", "_", ".alice", "_alice",
			"al ice", " alice", "alice ", "alice\n", "al\tice",
			`al"ice`, "al'ice", "al<ice", "al>ice",
			"al/ice", "al+ice", "alicé", "*",
		},
	)
}

func TestValidateSessionName(t *testing.T) {
	checkValidator(t, ValidateSessionName,
		[]string{"laptop", "0", "a", "a.b_c-d", "9lives", "wild-wasp-3kx", strings.Repeat("a", 63)},
		[]string{
			"", strings.Repeat("a", 64),
			"Laptop", "lapTop", ".hidden", "-x", "_x",
			"a b", " a", "a ", "a\n", "a\tb",
			`a"b`, "a'b", "a<b", "a>b",
			"a/b", "a+b", "sessión", "*",
		},
	)
}

func TestValidatePeer(t *testing.T) {
	checkValidator(t, ValidatePeer,
		[]string{"alice/laptop", "a-b/x.y_z", "a.b_c/x", "0/0", strings.Repeat("a", 39) + "/" + strings.Repeat("b", 63)},
		[]string{
			"", "alice", "/", "/laptop", "alice/", "alice/lap/top", "alice//laptop",
			"Alice/laptop", "aLice/laptop", "ALICE/laptop", // uppercase login part
			"alice/Laptop",
			"alice /laptop", "alice/ laptop", "alice/lap top", " alice/laptop", "alice/laptop\n",
			`ali"ce/laptop`, `alice/lap"top`, "ali<ce/laptop", "alice/lap>top",
			"../laptop", ".alice/laptop", "_alice/laptop", "alice/.laptop", "*",
			strings.Repeat("a", 40) + "/laptop", "alice/" + strings.Repeat("b", 64),
		},
	)
}

func TestSplitPeer(t *testing.T) {
	cases := []struct {
		peer, login, session string
	}{
		{"alice/laptop", "alice", "laptop"},
		{"a-b/x.y_z-1", "a-b", "x.y_z-1"},
		{"0/9", "0", "9"},
	}
	for _, tc := range cases {
		login, session, err := SplitPeer(tc.peer)
		if err != nil {
			t.Errorf("SplitPeer(%q) error: %v", tc.peer, err)
			continue
		}
		if login != tc.login || session != tc.session {
			t.Errorf("SplitPeer(%q) = %q, %q, want %q, %q", tc.peer, login, session, tc.login, tc.session)
		}
		if got := PeerName(login, session); got != tc.peer {
			t.Errorf("PeerName(%q, %q) = %q, want %q", login, session, got, tc.peer)
		}
	}

	// A rejection returns no parts, and an uppercase login says why.
	login, session, err := SplitPeer("Alice/laptop")
	if err == nil || login != "" || session != "" {
		t.Fatalf("SplitPeer(Alice/laptop) = %q, %q, %v, want empty parts and an error", login, session, err)
	}
	if !errors.Is(err, ErrInvalidName) || !strings.Contains(err.Error(), "lowercase") {
		t.Fatalf("SplitPeer(Alice/laptop) error = %v, want ErrInvalidName naming the lowercase rule", err)
	}
}

func TestValidateTopic(t *testing.T) {
	checkValidator(t, ValidateTopic,
		[]string{"conflict/widgets/12+15", "A", "z", "0", "a.b_c-d+e/f", "Topic/CASE", "alice/laptop", strings.Repeat("t", 200)},
		[]string{
			"", strings.Repeat("t", 201),
			"/lead", "+x", ".x", "-x", "_x",
			"a b", " a", "a ", "a\n", "a\tb",
			`a"b`, "a'b", "a<b", "a>b",
			"a*b", "*", "tópic", "a\\b", "a:b",
		},
	)
}

func TestValidateMessageID(t *testing.T) {
	checkValidator(t, ValidateMessageID,
		[]string{"12345678", "7f3c9a1e52b84d06a1c2e3f405162738", "A.b_c-d1", "--------", strings.Repeat("f", 64)},
		[]string{
			"", "1234567", strings.Repeat("f", 65),
			"1234 5678", " 12345678", "12345678\n",
			`1234"5678`, "1234'5678", "1234<5678", "1234>5678",
			"1234/5678", "1234+5678", "1234é5678", "*",
		},
	)
}

func TestValidateSource(t *testing.T) {
	checkValidator(t, ValidateSource,
		[]string{"", "peer-bus", "A.b_c", "0", strings.Repeat("s", 64)},
		[]string{
			strings.Repeat("s", 65),
			"peer bus", " ", "peer\nbus",
			`peer"bus`, "peer'bus", "peer<bus", "peer>bus",
			"a/b", "a+b", "sourcé", "*",
		},
	)
}

func TestNormalizeLogin(t *testing.T) {
	cases := map[string]string{
		"alice":   "alice",
		"Alice-B": "alice-b",
		"ALICE":   "alice",
		"a-1":     "a-1",
		"":        "",
	}
	for in, want := range cases {
		if got := NormalizeLogin(in); got != want {
			t.Errorf("NormalizeLogin(%q) = %q, want %q", in, got, want)
		}
	}
	if got := PeerName("Alice", "laptop"); got != "alice/laptop" {
		t.Errorf("PeerName(Alice, laptop) = %q, want alice/laptop", got)
	}
}

// TestInvalidNameErrorIsBounded: a rejected value is echoed in the error, cut
// short, so an oversized input cannot produce an oversized error.
func TestInvalidNameErrorIsBounded(t *testing.T) {
	huge := strings.Repeat("x y", 100000)
	for name, validate := range map[string]func(string) error{
		"login":   ValidateLogin,
		"session": ValidateSessionName,
		"peer":    ValidatePeer,
		"topic":   ValidateTopic,
		"id":      ValidateMessageID,
		"source":  ValidateSource,
	} {
		err := validate(huge)
		if err == nil {
			t.Fatalf("%s: oversized value accepted", name)
		}
		if len(err.Error()) > 400 {
			t.Errorf("%s: error is %d bytes long, want it bounded", name, len(err.Error()))
		}
	}
}

// TestCanonicalPeer: what somebody typed as a recipient becomes the peer name
// the wire format wants, with the login part in lower case; everything else
// about the name is checked as it is.
func TestCanonicalPeer(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		ok       bool
	}{
		{"alice/laptop", "alice/laptop", true},
		{"Alice/laptop", "alice/laptop", true},
		{"ALICE-B/work.1", "alice-b/work.1", true},
		{"alice", "", false},          // no session
		{"alice/Laptop", "", false},   // a session name is lower case as it is
		{"alice/bad name", "", false}, // a space
		{"/laptop", "", false},        // no login
		{"alice/", "", false},         // an empty session
		{"", "", false},
	} {
		got, err := CanonicalPeer(tc.in)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("CanonicalPeer(%q) = %q, %v; want %q, ok=%v", tc.in, got, err, tc.want, tc.ok)
		}
		if err != nil && !errors.Is(err, ErrInvalidName) {
			t.Errorf("CanonicalPeer(%q) error %v is not ErrInvalidName", tc.in, err)
		}
	}
}

func TestLoginOf(t *testing.T) {
	for _, tc := range []struct{ peer, want string }{
		{"alice/laptop", "alice"},
		{"alice/", "alice"},
		{"/laptop", ""},
		{"alice", "alice"},
		{"alice/a/b", "alice"},
		{"", ""},
	} {
		if got := LoginOf(tc.peer); got != tc.want {
			t.Errorf("LoginOf(%q) = %q, want %q", tc.peer, got, tc.want)
		}
	}
	if got := LoginOf(PeerName("Alice", "laptop")); got != "alice" {
		t.Errorf("LoginOf of a peer name = %q, want the login PeerName wrote", got)
	}
}

func TestEcho(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"short", "abc", `"abc"`},
		{"quoted", "a\"b\n", `"a\"b\n"`},
		{"at the limit", strings.Repeat("x", 80), `"` + strings.Repeat("x", 80) + `"`},
		{"over the limit", strings.Repeat("x", 81), `"` + strings.Repeat("x", 80) + `"…`},
	} {
		if got := Echo(tc.in); got != tc.want {
			t.Errorf("%s: Echo = %s, want %s", tc.name, got, tc.want)
		}
	}
}
