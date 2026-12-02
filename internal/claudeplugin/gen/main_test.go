package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/claudeplugin"
)

func tree(t *testing.T, version, ref string) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, ".claude-plugin")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	plugin := "{\n  \"name\": \"peerbus\",\n  \"version\": \"" + version + "\",\n  \"license\": \"MIT\"\n}\n"
	market := `{"plugins":[{"name":"peerbus","source":{"source":"github","repo":"nnemirovsky/peerbus","ref":"` + ref + `"}}]}`
	for name, body := range map[string]string{"plugin.json": plugin, "marketplace.json": market} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	skill := filepath.Join(root, "skills", "peerbus", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(skill), 0o755); err != nil {
		t.Fatal(err)
	}
	body := "# skill\n" + claudeplugin.RulesBegin + "\n" + claudeplugin.RulesEnd + "\n"
	if err := os.WriteFile(skill, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := claudeplugin.Write(root); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestRunCheckTag(t *testing.T) {
	root := tree(t, "1.2.3", "v1.2.3")
	cases := []struct {
		name     string
		args     []string
		code     int
		wantErr  string
		wantOut  string
		checkNil bool
	}{
		{"right tag", []string{"-root", root, "-check-tag", "v1.2.3"}, 0, "", "v1.2.3", true},
		{"wrong tag", []string{"-root", root, "-check-tag", "v1.2.4"}, 1, `tag "v1.2.4"`, "", false},
		{"tag without v", []string{"-root", root, "-check-tag", "1.2.3"}, 1, `tag "1.2.3" is not "v1.2.3"`, "", false},
		{"bad flag", []string{"-nope"}, 2, "flag provided but not defined", "", false},
		{"stray argument", []string{"-root", root, "extra"}, 2, "unexpected argument", "", false},
		{"no manifests", []string{"-root", t.TempDir(), "-check-tag", "v1.2.3"}, 1, "plugin manifest", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var out, errb bytes.Buffer
			if got := run(c.args, &out, &errb); got != c.code {
				t.Fatalf("exit = %d, want %d (stderr %q)", got, c.code, errb.String())
			}
			if !strings.Contains(errb.String(), c.wantErr) {
				t.Errorf("stderr = %q, want %q", errb.String(), c.wantErr)
			}
			if !strings.Contains(out.String(), c.wantOut) {
				t.Errorf("stdout = %q, want %q", out.String(), c.wantOut)
			}
			if c.checkNil && errb.Len() != 0 {
				t.Errorf("stderr = %q", errb.String())
			}
		})
	}
}

func TestRunRefMismatch(t *testing.T) {
	root := tree(t, "1.2.3", "v1.2.2")
	var out, errb bytes.Buffer
	if got := run([]string{"-root", root, "-check-tag", "v1.2.3"}, &out, &errb); got != 1 {
		t.Fatalf("exit = %d", got)
	}
	if want := `the marketplace ref is "v1.2.2", want "v1.2.3"`; !strings.Contains(errb.String(), want) {
		t.Errorf("stderr = %q, want %q", errb.String(), want)
	}
	if strings.Contains(errb.String(), "tag ") {
		t.Errorf("stderr = %q blames the tag, which is right", errb.String())
	}
}

func TestRunWritesRenderedFiles(t *testing.T) {
	root := tree(t, "1.2.3", "v1.2.3")
	snippet := filepath.Join(root, "docs", "integrations", "agents-snippet.md")
	if err := os.WriteFile(snippet, []byte("stale\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if got := run([]string{"-root", root}, &out, &errb); got != 0 {
		t.Fatalf("exit = %d, stderr %q", got, errb.String())
	}
	if !strings.Contains(out.String(), "agents-snippet.md") || strings.Contains(out.String(), "SKILL.md") {
		t.Errorf("stdout = %q, want only the stale file reported", out.String())
	}
	if got, _ := os.ReadFile(snippet); string(got) == "stale\n" {
		t.Error("snippet not rewritten")
	}
	// A second run changes nothing.
	out.Reset()
	if got := run([]string{"-root", root}, &out, &errb); got != 0 || out.Len() != 0 {
		t.Errorf("second run: exit %d, stdout %q", got, out.String())
	}
	// A tree whose skill has no markers fails.
	bad := tree(t, "1.2.3", "v1.2.3")
	if err := os.WriteFile(filepath.Join(bad, "skills", "peerbus", "SKILL.md"), []byte("no markers\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	errb.Reset()
	if got := run([]string{"-root", bad}, &out, &errb); got != 1 || !strings.Contains(errb.String(), "begin marker is missing") {
		t.Errorf("exit %d, stderr %q", got, errb.String())
	}
}

func TestRunCheckTagStale(t *testing.T) {
	root := tree(t, "1.2.3", "v1.2.3")
	if err := os.WriteFile(filepath.Join(root, "docs", "integrations", "agents-snippet.md"), []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if got := run([]string{"-root", root, "-check-tag", "v1.2.3"}, &out, &errb); got != 1 || !strings.Contains(errb.String(), "run go generate ./internal/claudeplugin") {
		t.Errorf("exit %d, stderr %q", got, errb.String())
	}
}
