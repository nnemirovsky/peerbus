package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
		{"tag without v", []string{"-root", root, "-check-tag", "1.2.3"}, 1, "tag", "", false},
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
}
