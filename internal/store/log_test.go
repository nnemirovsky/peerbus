package store

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

func TestEnsureTopic(t *testing.T) {
	s, clock := openClocked(t)

	first, created, err := s.EnsureTopic("conflict/widgets/12+15", "alice/laptop")
	if err != nil || !created {
		t.Fatalf("EnsureTopic = (%+v, %v, %v), want a created topic", first, created, err)
	}
	want := Log{
		ID: first.ID, Kind: wire.KindTopic, Name: "conflict/widgets/12+15",
		Created: testEpoch, CreatedBy: "alice/laptop", LastActivity: testEpoch,
	}
	if first != want || first.ID == 0 {
		t.Fatalf("created topic = %+v, want %+v", first, want)
	}
	if ref := first.Ref(); ref != topicRef("conflict/widgets/12+15") {
		t.Fatalf("Ref = %+v", ref)
	}

	clock.Advance(time.Hour)
	second, created, err := s.EnsureTopic("conflict/widgets/12+15", "bob/desk")
	if err != nil || created {
		t.Fatalf("second EnsureTopic = (%+v, %v, %v), want the existing topic", second, created, err)
	}
	if second != want {
		t.Fatalf("ensured topic = %+v, want %+v (creator and times kept)", second, want)
	}

	// A topic name is case-sensitive.
	other, created, err := s.EnsureTopic("Conflict/widgets/12+15", "bob/desk")
	if err != nil || !created || other.ID == first.ID {
		t.Fatalf("EnsureTopic with another case = (%+v, %v, %v), want a second topic", other, created, err)
	}

	if _, _, err := s.EnsureTopic("", "alice/laptop"); err == nil {
		t.Fatal("EnsureTopic with an empty name: want an error, got nil")
	}
}

func TestGetLog(t *testing.T) {
	s := openTemp(t)
	if _, err := s.GetLog(broadcastRef); !errors.Is(err, ErrUnknownLog) {
		t.Fatalf("broadcast log in a fresh store: got %v, want ErrUnknownLog", err)
	}
	mustSession(t, s, "alice", "laptop")
	if _, _, err := s.EnsureTopic("notes", "alice/laptop"); err != nil {
		t.Fatalf("EnsureTopic: %v", err)
	}

	tests := []struct {
		name    string
		ref     wire.LogRef
		wantErr error
	}{
		{"a topic", topicRef("notes"), nil},
		{"an inbox", inboxRef("alice/laptop"), nil},
		{"the broadcast log", broadcastRef, nil},
		{"an unknown topic", topicRef("minutes"), ErrUnknownLog},
		{"a topic name in another case", topicRef("Notes"), ErrUnknownLog},
		{"the inbox of a session that does not exist", inboxRef("alice/desk"), ErrUnknownLog},
		{"a topic name asked for as an inbox", inboxRef("notes"), ErrUnknownLog},
		{"an unknown kind", wire.LogRef{Kind: "queue", Name: "notes"}, ErrUnknownLog},
		{"the zero ref", wire.LogRef{}, ErrUnknownLog},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s.GetLog(tc.ref)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("GetLog: got %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr == nil && got.Ref() != tc.ref {
				t.Fatalf("GetLog = %+v, want the log %+v", got, tc.ref)
			}
		})
	}
}

// TestListTopics: the prefix is compared as text, so a pattern character in
// it matches only itself, and only topic logs are listed.
func TestListTopics(t *testing.T) {
	s := openTemp(t)
	// The inbox and the broadcast log of this session are not topics.
	mustSession(t, s, "alice", "laptop")
	for _, name := range []string{"conflict/widgets/12+15", "conflict/gears", "Conflict/x", "con_flict", "confab", "notes"} {
		if _, _, err := s.EnsureTopic(name, "alice/laptop"); err != nil {
			t.Fatalf("EnsureTopic(%q): %v", name, err)
		}
	}

	tests := []struct {
		name   string
		prefix string
		want   []string
	}{
		{"everything, ordered by name", "", []string{"Conflict/x", "con_flict", "confab", "conflict/gears", "conflict/widgets/12+15", "notes"}},
		{"a path prefix", "conflict/", []string{"conflict/gears", "conflict/widgets/12+15"}},
		{"a whole name", "notes", []string{"notes"}},
		{"case-sensitive", "Con", []string{"Conflict/x"}},
		{"an underscore is not a wildcard", "con_", []string{"con_flict"}},
		{"a percent sign is not a wildcard", "con%", nil},
		{"longer than every name", "conflict/widgets/12+15/more", nil},
		{"no match", "alice", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			topics, err := s.ListTopics(tc.prefix)
			if err != nil {
				t.Fatalf("ListTopics(%q): %v", tc.prefix, err)
			}
			var got []string
			for _, topic := range topics {
				if topic.Kind != wire.KindTopic {
					t.Fatalf("ListTopics returned the %s log %q", topic.Kind, topic.Name)
				}
				got = append(got, topic.Name)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("ListTopics(%q) = %v, want %v", tc.prefix, got, tc.want)
			}
		})
	}
}
