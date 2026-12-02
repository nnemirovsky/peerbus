package claudeplugin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/framing"
)

func TestRenderedFilesAreCurrent(t *testing.T) {
	stale, err := check(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(stale) > 0 {
		t.Fatalf("stale generated files %v: run go generate ./internal/claudeplugin", stale)
	}
}

func TestRenderRegion(t *testing.T) {
	const body = "pre\n\n- a\n- b\n"
	head, tail := "# title\n\ntext before\n", "\ntext after\n"
	cases := []struct {
		name string
		in   string
		want string // empty: an error holding errPart
		err  string
	}{
		{
			name: "replace",
			in:   head + RulesBegin + "\nold\nlines\n" + RulesEnd + "\n" + tail,
			want: head + RulesBegin + "\n" + body + RulesEnd + "\n" + tail,
		},
		{
			name: "empty region",
			in:   head + RulesBegin + "\n" + RulesEnd + "\n" + tail,
			want: head + RulesBegin + "\n" + body + RulesEnd + "\n" + tail,
		},
		{
			name: "idempotent",
			in:   head + RulesBegin + "\n" + body + RulesEnd + "\n" + tail,
			want: head + RulesBegin + "\n" + body + RulesEnd + "\n" + tail,
		},
		{name: "missing begin", in: head + RulesEnd + "\n", err: "begin marker is missing"},
		{name: "missing end", in: head + RulesBegin + "\n" + tail, err: "end marker is missing"},
		{name: "end before begin", in: RulesEnd + "\n" + RulesBegin + "\n", err: "comes before"},
		{name: "begin twice", in: RulesBegin + "\n" + RulesBegin + "\n" + RulesEnd + "\n", err: "begin marker appears twice"},
		{name: "end twice", in: RulesBegin + "\n" + RulesEnd + "\n" + RulesEnd + "\n", err: "end marker appears twice"},
		{name: "marker inside a line is no marker", in: "x " + RulesBegin + "\n" + RulesEnd + "\n", err: "begin marker is missing"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := renderRegion([]byte(c.in), body)
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Fatalf("err = %v, want one holding %q", err, c.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != c.want {
				t.Errorf("got\n%q\nwant\n%q", got, c.want)
			}
		})
	}
}

func TestRenderedSkillHoldsEveryRuleInOrder(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(UsageSkill)))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	b := strings.Index(text, RulesBegin)
	e := strings.Index(text, RulesEnd)
	if b < 0 || e < b {
		t.Fatalf("markers: begin %d, end %d", b, e)
	}
	region := text[b+len(RulesBegin) : e]
	if !strings.Contains(region, framing.Preamble) {
		t.Error("the region lacks the preamble")
	}
	var bullets []string
	for _, l := range strings.Split(region, "\n") {
		if strings.HasPrefix(l, "- ") {
			bullets = append(bullets, strings.TrimPrefix(l, "- "))
		}
	}
	rules := framing.Rules()
	if len(bullets) != len(rules) {
		t.Fatalf("%d bullets, %d rules", len(bullets), len(rules))
	}
	for i := range rules {
		if bullets[i] != rules[i] {
			t.Errorf("bullet %d = %q, want %q", i, bullets[i], rules[i])
		}
	}
}

func TestSnippetHoldsPreambleAndEveryRule(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(AgentsSnippet)))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.HasPrefix(text, "<!-- rendered by go generate") {
		t.Error("the first line is not the rendered comment")
	}
	if !strings.Contains(text, framing.Preamble) {
		t.Error("no preamble")
	}
	last := -1
	for _, r := range framing.Rules() {
		i := strings.Index(text, "- "+r+"\n")
		if i < 0 {
			t.Errorf("rule missing: %q", r)
		}
		if i < last {
			t.Errorf("rule out of order: %q", r)
		}
		last = i
	}
	for _, want := range []string{"bus_drain", "peerbus pull", "peerbus status --json"} {
		if !strings.Contains(text, want) {
			t.Errorf("snippet lacks %q", want)
		}
	}
	if strings.HasSuffix(text, "\n\n") {
		t.Error("trailing blank line")
	}
}

func TestWriteOnTempTree(t *testing.T) {
	root := t.TempDir()
	if _, err := Write(root); err == nil || !strings.Contains(err.Error(), UsageSkill) {
		t.Fatalf("Write without a skill: %v", err)
	}
	seedRendered(t, root)
	if stale, err := check(root); err != nil || len(stale) != 0 {
		t.Fatalf("after Write: stale %v, err %v", stale, err)
	}
	wrote, err := Write(root)
	if err != nil || len(wrote) != 0 {
		t.Fatalf("second Write: wrote %v, err %v", wrote, err)
	}
	skill := filepath.Join(root, filepath.FromSlash(UsageSkill))
	if err := os.WriteFile(skill, []byte("# skill\n"+RulesBegin+"\nhand edit\n"+RulesEnd+"\nkept\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stale, err := check(root)
	if err != nil || len(stale) != 1 || stale[0] != UsageSkill {
		t.Fatalf("Check = %v, %v", stale, err)
	}
	wrote, err = Write(root)
	if err != nil || len(wrote) != 1 || wrote[0] != UsageSkill {
		t.Fatalf("Write = %v, %v", wrote, err)
	}
	got, _ := os.ReadFile(skill)
	if !strings.HasSuffix(string(got), RulesEnd+"\nkept\n") || strings.Contains(string(got), "hand edit") {
		t.Errorf("skill = %q", got)
	}
}
