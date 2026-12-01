package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

// downKeys answers every lookup with one set and fails the lookups of the
// key fingerprints the test marks.
type downKeys struct {
	mu   sync.Mutex
	set  keys.Set
	down map[string]bool
}

func (d *downKeys) setDown(fp string, down bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.down[fp] = down
}

func (d *downKeys) Keys(_ context.Context, _, want string) (keys.Set, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.down[want] {
		return keys.Set{}, errors.New("the key source is down")
	}
	return d.set, nil
}

func newTestSSHSigner(t *testing.T) (trust.SSHSigner, ssh.PublicKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := trust.NewSSHSigner(s)
	if err != nil {
		t.Fatal(err)
	}
	return signer, s.PublicKey()
}

// TestPullStopsAtAnUncheckedRecord: under client.AcceptSigned a record whose
// keys cannot be looked up stops the pull. What came before it is printed
// and acked (unless the pull does not ack), it and the records behind it are
// not printed and not acked, and the pull fails. Once the keys are back the
// rest is printed.
func TestPullStopsAtAnUncheckedRecord(t *testing.T) {
	for _, ack := range []bool{true, false} {
		name := "acking"
		if !ack {
			name = "no-ack"
		}
		t.Run(name, func(t *testing.T) {
			c, b := connected(t, "")
			first, firstKey := newTestSSHSigner(t)
			second, secondKey := newTestSSHSigner(t)
			var set keys.Set
			set.Add(firstKey, keys.SourceGitHubSigning)
			set.Add(secondKey, keys.SourceGitHubSigning)
			source := &downKeys{set: set, down: map[string]bool{second.Fingerprint(): true}}

			bob := client.New(b.URL(), b.Token("bob"))
			ctx := context.Background()
			if _, err := bob.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: "desk"}); err != nil {
				t.Fatal(err)
			}
			for _, m := range []struct {
				text   string
				signer trust.Signer
			}{{`"one"`, first}, {`"two"`, second}, {`"three"`, first}} {
				s := &client.Sender{Client: bob, Session: "desk", Peer: "bob/desk", Signer: m.signer}
				if _, err := s.Send(ctx, wire.KindDirect, "alice/laptop", []byte(m.text)); err != nil {
					t.Fatal(err)
				}
			}

			newReceiver := func() *client.Receiver {
				r := &client.Receiver{
					Self:      "alice/laptop",
					Accept:    client.AcceptSigned,
					Verifiers: []trust.Verifier{trust.SSHVerifier{Keys: source}},
					Dedupe:    client.NewDedupe(),
					Logger:    slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)),
				}
				if !ack {
					r.Dedupe = nil
				}
				return r
			}

			var out bytes.Buffer
			rcv := newReceiver()
			_, err := c.pullPages(ctx, "laptop", rcv, &printer{w: &out}, 0, ack)
			var unchecked *client.UncheckedError
			if !errors.As(err, &unchecked) {
				t.Fatalf("err = %v, want one that wraps an UncheckedError", err)
			}
			var ee *exitError
			if !errors.As(err, &ee) || ee.code != ExitFailed {
				t.Fatalf("err = %v, want exit code %d", err, ExitFailed)
			}
			if !strings.Contains(out.String(), "| one") || strings.Contains(out.String(), "| two") || strings.Contains(out.String(), "| three") {
				t.Fatalf("stdout:\n%s\nwant the first record only", out.String())
			}
			wantLeft := 2
			if !ack {
				wantLeft = 3
			}
			if left := unreadIDs(t, b, "alice", "laptop"); len(left) != wantLeft {
				t.Fatalf("unread = %d, want %d: the unchecked record and the ones behind it are never acked", len(left), wantLeft)
			}
			if rcv.Dedupe != nil && rcv.Dedupe.Len() != 0 {
				t.Fatalf("the seen-id cache holds %d ids after the ack", rcv.Dedupe.Len())
			}

			source.setDown(second.Fingerprint(), false)
			out.Reset()
			rcv = newReceiver()
			if _, err := c.pullPages(ctx, "laptop", rcv, &printer{w: &out}, 0, ack); err != nil {
				t.Fatalf("pull after the recovery: %v", err)
			}
			text := out.String()
			if !strings.Contains(text, "| two") || !strings.Contains(text, "| three") {
				t.Fatalf("stdout after the recovery:\n%s", text)
			}
			if ack {
				if left := unreadIDs(t, b, "alice", "laptop"); len(left) != 0 {
					t.Fatalf("unread = %v, want none", left)
				}
			}
		})
	}
}

// TestPullKeepsOtherLogsFlowingWhileOneIsHeld: an unchecked record in the
// inbox holds back the inbox only. The topic, which the broker pages after
// the inbox, is printed (and acked, unless the pull does not ack), the inbox
// record behind the held one is not, and the pull fails. Every page holds one
// record, so the pages behind the held one must leave the inbox out.
func TestPullKeepsOtherLogsFlowingWhileOneIsHeld(t *testing.T) {
	for _, ack := range []bool{true, false} {
		name := "acking"
		if !ack {
			name = "no-ack"
		}
		t.Run(name, func(t *testing.T) {
			c, b := connected(t, "", brokertest.WithPageBytes(1))
			good, goodKey := newTestSSHSigner(t)
			bad, badKey := newTestSSHSigner(t)
			var set keys.Set
			set.Add(goodKey, keys.SourceGitHubSigning)
			set.Add(badKey, keys.SourceGitHubSigning)
			source := &downKeys{set: set, down: map[string]bool{bad.Fingerprint(): true}}

			ctx := context.Background()
			const topic = "conflict/widgets/12+15"
			if _, err := c.client.Subscribe(ctx, wire.SubscribeRequest{Session: "laptop", Topic: topic}); err != nil {
				t.Fatal(err)
			}
			bob := client.New(b.URL(), b.Token("bob"))
			if _, err := bob.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: "desk"}); err != nil {
				t.Fatal(err)
			}
			for _, m := range []struct {
				kind   wire.Kind
				to     string
				text   string
				signer trust.Signer
			}{
				{wire.KindDirect, "alice/laptop", `"held"`, bad},
				{wire.KindDirect, "alice/laptop", `"behind"`, good},
				{wire.KindTopic, topic, `"topic-1"`, good},
				{wire.KindTopic, topic, `"topic-2"`, good},
			} {
				s := &client.Sender{Client: bob, Session: "desk", Peer: "bob/desk", Signer: m.signer}
				if _, err := s.Send(ctx, m.kind, m.to, []byte(m.text)); err != nil {
					t.Fatal(err)
				}
			}
			newReceiver := func() *client.Receiver {
				r := &client.Receiver{
					Self:      "alice/laptop",
					Accept:    client.AcceptSigned,
					Verifiers: []trust.Verifier{trust.SSHVerifier{Keys: source}},
					Dedupe:    client.NewDedupe(),
					Logger:    slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)),
				}
				if !ack {
					r.Dedupe = nil
				}
				return r
			}

			var out bytes.Buffer
			pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			_, err := c.pullPages(pctx, "laptop", newReceiver(), &printer{w: &out}, 0, ack)
			var unchecked *client.UncheckedError
			if !errors.As(err, &unchecked) || pctx.Err() != nil {
				t.Fatalf("err = %v, want one that wraps an UncheckedError", err)
			}
			text := out.String()
			if !strings.Contains(text, "| topic-1") || !strings.Contains(text, "| topic-2") ||
				strings.Contains(text, "| held") || strings.Contains(text, "| behind") {
				t.Fatalf("stdout:\n%s\nwant both topic records and nothing of the inbox", text)
			}
			wantLeft := 2
			if !ack {
				wantLeft = 4
			}
			if left := unreadIDs(t, b, "alice", "laptop"); len(left) != wantLeft {
				t.Fatalf("unread = %d, want %d", len(left), wantLeft)
			}

			source.setDown(bad.Fingerprint(), false)
			out.Reset()
			if _, err := c.pullPages(ctx, "laptop", newReceiver(), &printer{w: &out}, 0, ack); err != nil {
				t.Fatalf("pull after the recovery: %v", err)
			}
			if text := out.String(); !strings.Contains(text, "| held") || !strings.Contains(text, "| behind") ||
				strings.Index(text, "| held") > strings.Index(text, "| behind") {
				t.Fatalf("stdout after the recovery:\n%s", text)
			}
		})
	}
}
