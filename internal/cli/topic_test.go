package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

func TestTopicCreateInfoList(t *testing.T) {
	b := brokertest.New(t)
	env := userWithSession(t, b, "alice", "laptop")

	if r := runCLI(t, env, "topic", "create", "conflict/widgets/12+15").wantCode(t, 0); r.stdout != "created topic conflict/widgets/12+15\n" {
		t.Fatalf("create: %q", r.stdout)
	}
	if r := runCLI(t, env, "topic", "create", "conflict/widgets/12+15").wantCode(t, 0); r.stdout != "topic exists conflict/widgets/12+15\n" {
		t.Fatalf("create again: %q", r.stdout)
	}
	runCLI(t, env, "topic", "create", "other").wantCode(t, 0)

	info := runCLI(t, env, "topic", "info", "conflict/widgets/12+15").wantCode(t, 0)
	for _, want := range []string{"topic:    conflict/widgets/12+15", "by alice", "head:     0"} {
		if !strings.Contains(info.stdout, want) {
			t.Errorf("info lacks %q:\n%s", want, info.stdout)
		}
	}
	list := runCLI(t, env, "topic", "list", "conflict/").wantCode(t, 0)
	if !strings.Contains(list.stdout, "conflict/widgets/12+15") || strings.Contains(list.stdout, "other") {
		t.Fatalf("list with a prefix:\n%s", list.stdout)
	}
	everything := runCLI(t, env, "topic", "list").wantCode(t, 0)
	if !strings.Contains(everything.stdout, "other") || !strings.Contains(everything.stdout, "conflict/") {
		t.Fatalf("list:\n%s", everything.stdout)
	}
}

func TestTopicErrors(t *testing.T) {
	b := brokertest.New(t)
	env := userWithSession(t, b, "alice", "laptop")
	tests := []struct {
		name string
		args []string
		code int
		want string
	}{
		{"unknown topic maps to exit 1 with the broker message", []string{"topic", "info", "nothing-here"}, 1, "unknown_topic"},
		{"invalid name", []string{"topic", "create", "bad name"}, 2, "topic"},
		{"missing name", []string{"topic", "create"}, 2, "usage: peerbus topic create"},
		{"extra argument", []string{"topic", "info", "a", "b"}, 2, "usage: peerbus topic info"},
		{"list takes one prefix", []string{"topic", "list", "a", "b"}, 2, "usage: peerbus topic list"},
		{"no subcommand", []string{"topic"}, 2, "usage:"},
		{"unknown subcommand", []string{"topic", "frob"}, 2, `unknown topic command "frob"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := runCLI(t, env, tt.args...).wantCode(t, tt.code)
			if !strings.Contains(r.stderr, tt.want) {
				t.Fatalf("stderr = %q, want %q", r.stderr, tt.want)
			}
		})
	}
}

func TestSubscribeAndUnsubscribe(t *testing.T) {
	b := brokertest.New(t)
	alice := userWithSession(t, b, "alice", "laptop")
	bob := userWithSession(t, b, "bob", "desk")
	for _, text := range []string{"one", "two", "three"} {
		runCLI(t, bob, "send", "--topic", "alpha", text).wantCode(t, 0)
	}
	subs := func() map[string]wire.Subscription {
		t.Helper()
		reply, err := client.New(b.URL(), b.Token("alice")).Subscriptions(context.Background(), wire.SessionRequest{Session: "laptop"})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]wire.Subscription{}
		for _, s := range reply.Subscriptions {
			out[logLabel(s.Log)] = s
		}
		return out
	}

	r := runCLI(t, alice, "subscribe", "alpha").wantCode(t, 0)
	if r.stdout != "subscribed laptop to topic alpha: cursor 0, head 3, unread 3\n" {
		t.Fatalf("subscribe: %q", r.stdout)
	}
	r = runCLI(t, alice, "subscribe", "alpha", "--from", "end").wantCode(t, 0)
	if !strings.Contains(r.stdout, "cursor 3, head 3, unread 0") {
		t.Fatalf("subscribe --from end: %q", r.stdout)
	}
	r = runCLI(t, alice, "subscribe", "--from", "seq:1", "alpha").wantCode(t, 0)
	if !strings.Contains(r.stdout, "cursor 1, head 3, unread 2") {
		t.Fatalf("subscribe --from seq:1: %q", r.stdout)
	}
	if _, ok := subs()["topic alpha"]; !ok {
		t.Fatal("the subscription is not on the broker")
	}

	r = runCLI(t, alice, "unsubscribe", "alpha").wantCode(t, 0)
	if r.stdout != "unsubscribed laptop from topic alpha\n" {
		t.Fatalf("unsubscribe: %q", r.stdout)
	}
	if _, ok := subs()["topic alpha"]; ok {
		t.Fatal("the subscription is still on the broker")
	}
}

func TestSubscribeUsageAndAPIErrors(t *testing.T) {
	b := brokertest.New(t)
	env := userWithSession(t, b, "alice", "laptop")
	for _, from := range []string{"middle", "seq:x", "seq:-1", "session:Bad Name"} {
		r := runCLI(t, env, "subscribe", "alpha", "--from", from).wantCode(t, 2)
		if !strings.Contains(r.stderr, "--from must be") {
			t.Errorf("--from %q: stderr = %q", from, r.stderr)
		}
	}
	runCLI(t, env, "subscribe").wantCode(t, 2)
	runCLI(t, env, "unsubscribe").wantCode(t, 2)
	r := runCLI(t, env, "subscribe", "alpha", "--from", "session:nowhere").wantCode(t, 1)
	if !strings.Contains(r.stderr, "unknown_session") {
		t.Fatalf("stderr = %q", r.stderr)
	}
}
