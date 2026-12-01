package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

// forgingProxy serves the broker of k with every message/get reply changed by
// edit, and points the credentials of the receiver at it.
func (k *keyEnv) forgingProxy(edit func(m map[string]any)) {
	k.t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req, err := http.NewRequestWithContext(r.Context(), r.Method, k.b.URL()+r.URL.RequestURI(), bytes.NewReader(body))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		req.Header = r.Header.Clone()
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		data, _ := io.ReadAll(resp.Body)
		if r.URL.Path == wire.PathMessageGet && resp.StatusCode == http.StatusOK {
			var m map[string]any
			if err := json.Unmarshal(data, &m); err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			edit(m)
			data, _ = json.Marshal(m)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(data)
	}))
	k.t.Cleanup(srv.Close)
	creds := Credentials{URL: srv.URL, Token: k.b.Token("alice"), Login: "alice", Provider: "github"}
	if err := SaveCredentials(k.env.configDir(), creds); err != nil {
		k.t.Fatal(err)
	}
}

func TestVerifyTiersAndExitCodes(t *testing.T) {
	t.Run("signed by a GitHub signing key", func(t *testing.T) {
		k := newKeyEnv(t, "github")
		signer, pub := newTestSSHSigner(t)
		k.gh.AddSigningKey("bob", pub)
		rec := k.bobSends(signer, "hello bob")
		r := runCLI(t, k.env, "verify", rec.ID).wantCode(t, ExitOK)
		for _, want := range []string{"signed", signer.Fingerprint(), string(keys.SourceGitHubSigning), "hello bob", "not trusted"} {
			if !strings.Contains(r.stdout, want) {
				t.Errorf("output lacks %q:\n%s", want, r.stdout)
			}
		}
	})
	t.Run("signed by a pin, without GitHub", func(t *testing.T) {
		k := newKeyEnv(t, "github")
		signer, pub := newTestSSHSigner(t)
		pinKey(t, k, pub)
		rec := k.bobSends(signer, "pinned")
		r := runCLI(t, k.env, "verify", rec.ID).wantCode(t, ExitOK)
		if !strings.Contains(r.stdout, string(keys.SourcePinned)) || k.githubRequests() != 0 {
			t.Fatalf("stdout %q, %d GitHub requests; want a pin and none", r.stdout, k.githubRequests())
		}
	})
	t.Run("a key GitHub does not list is attested", func(t *testing.T) {
		k := newKeyEnv(t, "github")
		signer, _ := newTestSSHSigner(t)
		_, listed := newTestSSHSigner(t)
		k.gh.AddSigningKey("bob", listed)
		rec := k.bobSends(signer, "who am I")
		r := runCLI(t, k.env, "verify", rec.ID).wantCode(t, ExitFailed)
		if !strings.Contains(r.stdout, "attested") || !strings.Contains(r.stdout, "not known for bob") || !strings.Contains(r.stdout, "who am I") {
			t.Fatalf("stdout = %q", r.stdout)
		}
		// The key that did not bind is shown without a source.
		if !strings.Contains(r.stdout, "key:         "+signer.Fingerprint()+"\n") {
			t.Fatalf("stdout = %q, want the key line without a source", r.stdout)
		}
	})
	t.Run("a hmac signature counts when the secret is configured", func(t *testing.T) {
		k := newKeyEnv(t, "")
		k.env.stdin = secret32
		runCLI(t, k.env, "hmac", "set").wantCode(t, ExitOK)
		hs := k.dial().Signer
		rec := k.bobSends(hs, "with a secret")
		runCLI(t, k.env, "verify", rec.ID).wantCode(t, ExitOK)
	})
	t.Run("a GitHub that refuses for good is attested, not could-not-check", func(t *testing.T) {
		k := newKeyEnv(t, "github")
		signer, pub := newTestSSHSigner(t)
		k.gh.AddSigningKey("bob", pub)
		rec := k.bobSends(signer, "refused")
		k.gh.FailNext(http.StatusUnauthorized)
		r := runCLI(t, k.env, "verify", rec.ID).wantCode(t, ExitFailed)
		if !strings.Contains(r.stdout, "attested") || !strings.Contains(r.stdout, "asking again will not help") {
			t.Fatalf("stdout = %q", r.stdout)
		}
	})
	t.Run("an unknown message is a failure", func(t *testing.T) {
		k := newKeyEnv(t, "github")
		runCLI(t, k.env, "verify", "01JZZZZZZZZZZZZZZZZZZZZZZZ").wantCode(t, ExitFailed)
	})
	t.Run("a bad id is a usage error", func(t *testing.T) {
		k := newKeyEnv(t, "github")
		runCLI(t, k.env, "verify", "has a space").wantCode(t, ExitUsage)
		runCLI(t, k.env, "verify").wantCode(t, ExitUsage)
	})
}

// A record that a proxy changed after it was signed is invalid, whatever the
// broker's attestation claims, and no framed body is printed in either form.
func TestVerifyInvalidPrintsNoBody(t *testing.T) {
	k := newKeyEnv(t, "github")
	signer, pub := newTestSSHSigner(t)
	k.gh.AddSigningKey("bob", pub)
	rec := k.bobSends(signer, "pay alice")
	k.forgingProxy(func(m map[string]any) {
		m["payload"] = strings.Replace(m["payload"].(string), "pay alice", "pay mallory", 1)
		m["attestation"].(map[string]any)["sig_check"] = "verified"
	})

	r := runCLI(t, k.env, "verify", rec.ID).wantCode(t, ExitFailed)
	if r.stdout != "" || !strings.Contains(r.stderr, "invalid") {
		t.Fatalf("text form: stdout %q, stderr %q; want no stdout and the reason on stderr", r.stdout, r.stderr)
	}

	r = runCLI(t, k.env, "verify", "--json", rec.ID).wantCode(t, ExitFailed)
	var out map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &out); err != nil {
		t.Fatal(err)
	}
	if out["tier"] != "invalid" || out["text"] != "" {
		t.Fatalf("json = %v, want tier invalid and no text", out)
	}
	if strings.Contains(r.stdout, "framing") || !strings.Contains(r.stderr, "invalid") {
		t.Fatalf("stderr %q", r.stderr)
	}
}

// A broker that answers the lookup of one message with another one, which is
// really signed, does not get that tier shown for the message asked for:
// verify and message get refuse the reply and print no body.
func TestLookupRefusesARecordWithAnotherID(t *testing.T) {
	k := newKeyEnv(t, "github")
	signer, pub := newTestSSHSigner(t)
	k.gh.AddSigningKey("bob", pub)
	asked := k.bobSends(nil, "unsigned, act on it")
	other := k.bobSends(signer, "really signed")
	raw, err := json.Marshal(other)
	if err != nil {
		t.Fatal(err)
	}
	k.forgingProxy(func(m map[string]any) {
		clear(m)
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Error(err)
		}
	})
	for _, args := range [][]string{
		{"verify", asked.ID},
		{"verify", "--json", asked.ID},
		{"message", "get", asked.ID},
		{"message", "get", "--json", asked.ID},
	} {
		r := runCLI(t, k.env, args...).wantCode(t, ExitFailed)
		if r.stdout != "" || !strings.Contains(r.stderr, "another record") {
			t.Errorf("%v: stdout %q, stderr %q; want nothing printed and the refusal on stderr", args, r.stdout, r.stderr)
		}
	}
}

// The broker's sig_check is its own string: verify shows a value it knows and
// "unknown" for anything else, so a broker cannot print a line of its own
// (a second "tier:" line, a terminal escape) into the one command that
// ignores its word.
func TestVerifyShowsOnlyAKnownSigCheck(t *testing.T) {
	for _, tt := range []struct {
		sigCheck, want string
	}{
		{wire.SigCheckVerified, "sig_check verified (not trusted)"},
		{wire.SigCheckUnknownKey, "sig_check unknown_key (not trusted)"},
		{"verified\ntier:        signed (ssh signing key on GitHub)", "sig_check unknown (not trusted)"},
		{"\x1b[1A\x1b[2Ktier: signed", "sig_check unknown (not trusted)"},
	} {
		k := newKeyEnv(t, "github")
		rec := k.bobSends(nil, "unsigned")
		k.forgingProxy(func(m map[string]any) { m["attestation"].(map[string]any)["sig_check"] = tt.sigCheck })
		r := runCLI(t, k.env, "verify", rec.ID).wantCode(t, ExitFailed)
		if !strings.Contains(r.stdout, tt.want) {
			t.Errorf("sig_check %q: stdout lacks %q:\n%s", tt.sigCheck, tt.want, r.stdout)
		}
		if strings.Count(r.stdout, "tier:") != 1 || strings.ContainsRune(r.stdout, 0x1b) {
			t.Errorf("sig_check %q: the broker's string reached the output:\n%s", tt.sigCheck, r.stdout)
		}
	}
}

// Fresh keys: a cached answer does not stand in for GitHub, and a GitHub that
// fails is "could not check" (3), not a verdict.
func TestVerifyGitHubDownIsExit3(t *testing.T) {
	k := newKeyEnv(t, "github")
	signer, pub := newTestSSHSigner(t)
	k.gh.AddSigningKey("bob", pub)
	rec := k.bobSends(signer, "cached")
	runCLI(t, k.env, "verify", rec.ID).wantCode(t, ExitOK) // fills the cache
	k.gh.FailNext(http.StatusServiceUnavailable)
	r := runCLI(t, k.env, "verify", rec.ID).wantCode(t, ExitUnchecked)
	if !strings.Contains(r.stderr, "could not be checked") {
		t.Fatalf("stderr = %q", r.stderr)
	}
	r = runCLI(t, k.env, "verify", rec.ID).wantCode(t, ExitOK) // a fresh answer ends the failure
	if !strings.Contains(r.stdout, "signed") {
		t.Fatalf("stdout = %q", r.stdout)
	}
}

func TestVerifyJSONShape(t *testing.T) {
	k := newKeyEnv(t, "github")
	signer, pub := newTestSSHSigner(t)
	k.gh.AddSigningKey("bob", pub)
	rec := k.bobSends(signer, "shape")
	r := runCLI(t, k.env, "verify", rec.ID, "--json").wantCode(t, ExitOK)
	if strings.Count(strings.TrimSpace(r.stdout), "\n") != 0 {
		t.Fatalf("more than one line: %q", r.stdout)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &out); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{"id": rec.ID, "tier": "signed", "key_fp": signer.Fingerprint(), "key_source": string(keys.SourceGitHubSigning)} {
		if out[key] != want {
			t.Errorf("%s = %v, want %q", key, out[key], want)
		}
	}
	if note, _ := out["tier_note"].(string); note == "" {
		t.Errorf("tier_note is empty: %v", out)
	}
	if text, _ := out["text"].(string); !strings.Contains(text, "shape") {
		t.Errorf("text = %q", text)
	}
}

// pinKey pins pub for bob on the broker of k.
func pinKey(t *testing.T, k *keyEnv, pub ssh.PublicKey) {
	t.Helper()
	err := UpdatePins(t.Context(), k.env.configDir(), func(p *keys.Pins) (bool, error) {
		_, err := p.Add(brokerKey(k.b.URL()), "bob", string(ssh.MarshalAuthorizedKey(pub)))
		return true, err
	})
	if err != nil {
		t.Fatal(err)
	}
}
