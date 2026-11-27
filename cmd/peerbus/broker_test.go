package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/audit"
	"github.com/nnemirovsky/peerbus/internal/store"
)

// TestBrokerServeNotAvailable: until the v2 broker is wired in, `serve` says
// so on stderr and exits 2, whatever flags it is given.
func TestBrokerServeNotAvailable(t *testing.T) {
	for _, args := range [][]string{{"serve"}, {"serve", "--db", "x.db"}, {"serve", "--version"}} {
		var out, errb bytes.Buffer
		if code := dispatch(args, &out, &errb); code != 2 {
			t.Fatalf("%v exit %d, want 2 (stderr=%q)", args, code, errb.String())
		}
		if !strings.Contains(errb.String(), "serve: not available in this build step") {
			t.Fatalf("%v stderr = %q, want the not-available message", args, errb.String())
		}
		if out.Len() != 0 {
			t.Fatalf("%v stdout = %q, want nothing", args, out.String())
		}
	}
}

// TestBrokerSecretWarning: the broker never needs the end-to-end HMAC secret,
// so having it in the broker's environment draws a warning and an empty one
// does not.
func TestBrokerSecretWarning(t *testing.T) {
	env := map[string]string{}
	getenv := func(k string) string { return env[k] }
	if w := brokerSecretWarning(getenv); w != "" {
		t.Fatalf("warning without the secret set: %q", w)
	}
	env[envHMACSecret] = strings.Repeat("x", 32)
	if w := brokerSecretWarning(getenv); !strings.Contains(w, envHMACSecret) || !strings.Contains(w, "does not use it") {
		t.Fatalf("warning = %q, want one naming %s", w, envHMACSecret)
	}
}

// TestBrokerAuditVerify: `audit` without `verify` is a usage error; `audit
// verify` reports an intact chain on an existing store and exits 0; on a path
// that holds no database it exits 2 and does not create one.
func TestBrokerAuditVerify(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "peerbus.db")

	var out, errb bytes.Buffer
	if code := dispatch([]string{"audit", "--db", db}, &out, &errb); code != 2 {
		t.Fatalf("`audit` without verb exit %d, want 2", code)
	}

	out.Reset()
	errb.Reset()
	if code := dispatch([]string{"audit", "verify", "--db", db}, &out, &errb); code != 2 {
		t.Fatalf("`audit verify` on a missing database exit %d, want 2 (stdout=%q)", code, out.String())
	}
	if !strings.Contains(errb.String(), "open store") || out.Len() != 0 {
		t.Fatalf("stderr = %q, stdout = %q, want an open error and no verdict", errb.String(), out.String())
	}
	if _, err := os.Stat(db); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("`audit verify` created %s (stat: %v)", db, err)
	}

	st, err := store.Open(db)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	app := audit.NewAppender(st)
	for _, ev := range []string{`{"kind":"login","login":"alice"}`, `{"kind":"session_create","session":"alice/laptop"}`} {
		if _, err := app.Append([]byte(ev)); err != nil {
			t.Fatalf("audit append: %v", err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}

	out.Reset()
	errb.Reset()
	if code := dispatch([]string{"audit", "verify", "--db", db}, &out, &errb); code != 0 {
		t.Fatalf("`audit verify` exit %d, want 0 (stderr=%q)", code, errb.String())
	}
	if !strings.Contains(out.String(), "audit chain OK") {
		t.Fatalf("stdout = %q, want 'audit chain OK'", out.String())
	}

	// --db is honoured on either side of the verb; anything else after the
	// verb is a usage error.
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"audit", "--db", db, "verify"}, 0},
		{[]string{"audit", "verify", "--db", filepath.Join(dir, "other.db")}, 2},
		{[]string{"audit", "--db", filepath.Join(dir, "other.db"), "verify", "--db", db}, 0},
		{[]string{"audit", "verify", "--db", db, "extra"}, 2},
		{[]string{"audit", "verify", "--no-such-flag"}, 2},
		{[]string{"audit", "--no-such-flag", "verify"}, 2},
	} {
		out.Reset()
		errb.Reset()
		if code := dispatch(tc.args, &out, &errb); code != tc.want {
			t.Fatalf("%v exit %d, want %d (stdout=%q stderr=%q)", tc.args, code, tc.want, out.String(), errb.String())
		}
	}

	// A tampered row is reported as a break with exit 1. The tampering goes
	// through the same audit-only open path the command uses.
	ro, err := store.OpenAudit(db)
	if err != nil {
		t.Fatalf("store.OpenAudit: %v", err)
	}
	if err := ro.AuditTamper(1, []byte(`{"kind":"forged"}`), "00"); err != nil {
		t.Fatalf("AuditTamper: %v", err)
	}
	if err := ro.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}

	out.Reset()
	errb.Reset()
	if code := dispatch([]string{"audit", "verify", "--db", db}, &out, &errb); code != 1 {
		t.Fatalf("`audit verify` on a tampered chain exit %d, want 1 (stderr=%q)", code, errb.String())
	}
	if !strings.Contains(out.String(), "audit chain BROKEN") {
		t.Fatalf("stdout = %q, want 'audit chain BROKEN'", out.String())
	}
}
