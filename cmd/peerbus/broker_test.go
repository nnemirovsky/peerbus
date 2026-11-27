package main

import (
	"bytes"
	"strings"
	"testing"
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

// TestBrokerAuditVerify: `audit` without `verify` is a usage error;
// `audit verify` on a fresh store reports an intact chain and exits 0.
func TestBrokerAuditVerify(t *testing.T) {
	dir := t.TempDir()
	db := dir + "/peerbus.db"

	var out, errb bytes.Buffer
	if code := dispatch([]string{"audit", "--db", db}, &out, &errb); code != 2 {
		t.Fatalf("`audit` without verb exit %d, want 2", code)
	}

	out.Reset()
	errb.Reset()
	if code := dispatch([]string{"audit", "verify", "--db", db}, &out, &errb); code != 0 {
		t.Fatalf("`audit verify` on a fresh store exit %d, want 0 (stderr=%q)", code, errb.String())
	}
	if !strings.Contains(out.String(), "audit chain OK") {
		t.Fatalf("stdout = %q, want 'audit chain OK'", out.String())
	}
}
