package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/cli"
	"github.com/nnemirovsky/peerbus/internal/mcp"
)

// launcherForm is how a skill runs the binary: through the plugin's launcher.
const launcherForm = `sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus"`

var (
	bareWordRE    = regexp.MustCompile(`(?:^|[^\w/.:@\[-])peerbus(?:\s|$)`)
	spanRE        = regexp.MustCompile("`([^`\n]+)`")
	upperWordRE   = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	commandWordRE = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	toolRE        = regexp.MustCompile(`\bbus_[a-z_]+`)
	variableRE    = regexp.MustCompile(`PEERBUS_[A-Z0-9_]+`)
	pluginPathRE  = regexp.MustCompile(`\$\{CLAUDE_PLUGIN_ROOT\}/([A-Za-z0-9_./-]+)`)
)

// invocation is one run of the peerbus binary that a document spells out.
type invocation struct {
	line   int
	fenced bool
	bare   bool // started at the word peerbus, not at the launcher form
	words  []string
}

// invocations finds the invocations of text: in fenced code blocks every
// line, elsewhere every inline code span.
func invocations(text string) []invocation {
	var out []invocation
	fenced := false
	for i, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fenced = !fenced
			continue
		}
		if fenced {
			out = append(out, invocationsIn(line, i+1, true)...)
			continue
		}
		for _, m := range spanRE.FindAllStringSubmatch(line, -1) {
			out = append(out, invocationsIn(m[1], i+1, false)...)
		}
	}
	return out
}

// invocationsIn finds the invocations that start in one line of code.
func invocationsIn(code string, line int, fenced bool) []invocation {
	var out []invocation
	rest := code
	for {
		var start int
		bare := false
		if i := strings.Index(rest, launcherForm); i >= 0 {
			start = i + len(launcherForm)
		} else if loc := bareWordRE.FindStringIndex(rest); loc != nil {
			start = loc[1]
			bare = true
		} else {
			return out
		}
		words := wordsOf(rest[start:])
		out = append(out, invocation{line: line, fenced: fenced, bare: bare, words: words})
		if proseAfter(words) {
			return out // a sentence that names the program, not a command line
		}
		rest = rest[start:]
	}
}

// proseAfter reports whether the first word of an invocation that is neither
// a flag nor a placeholder cannot be a command name.
func proseAfter(words []string) bool {
	for _, raw := range words {
		w := strings.Trim(raw, "[]")
		if w == "" || strings.HasPrefix(w, "--") || isPlaceholder(w) {
			continue
		}
		return !commandWordRE.MatchString(w)
	}
	return false
}

// wordsOf splits the rest of a line into the words of one invocation: it
// ends at a pipe, a semicolon, &&, a closing parenthesis, a comment or a
// redirection.
func wordsOf(rest string) []string {
	var words []string
	for _, w := range strings.Fields(rest) {
		if w == "|" || w == "&&" || w == "<" || strings.HasPrefix(w, "#") ||
			strings.HasPrefix(w, ">") || strings.HasPrefix(w, "2>") {
			break
		}
		cut := false
		for _, end := range []string{";", ")"} {
			if strings.HasSuffix(w, end) {
				w = strings.TrimSuffix(w, end)
				cut = true
			}
		}
		if w != "" {
			words = append(words, w)
		}
		if cut {
			break
		}
	}
	return words
}

// isPlaceholder reports whether w stands for a value: an upper-case word,
// <...>, ${...}, or @<...>.
func isPlaceholder(w string) bool {
	return upperWordRE.MatchString(w) || strings.HasPrefix(w, "<") ||
		strings.HasPrefix(w, "${") || strings.HasPrefix(w, "@")
}

// checkInvocations checks every invocation of text against the command
// table; bareOK allows a fenced line that runs the bare word.
func checkInvocations(path, text string, cmds []cli.Command, bareOK bool) []string {
	var problems []string
	for _, inv := range invocations(text) {
		where := fmt.Sprintf("%s:%d", path, inv.line)
		var cmd *cli.Command
		var flags []string
		var verbWord string
		cmdAt := -1
		for i, raw := range inv.words {
			w := strings.Trim(raw, "[]")
			switch {
			case w == "":
			case strings.HasPrefix(w, "--"):
				flags = append(flags, strings.TrimPrefix(strings.SplitN(w, "=", 2)[0], "--"))
			case isPlaceholder(w):
			case cmd == nil && cmdAt < 0:
				cmdAt = i
				if !commandWordRE.MatchString(w) {
					break // prose such as "peerbus plugin:", not a command
				}
				j := slices.IndexFunc(cmds, func(c cli.Command) bool { return c.Name == w })
				if j < 0 {
					problems = append(problems, fmt.Sprintf("%s: unknown command %q", where, w))
					break
				}
				cmd = &cmds[j]
			}
			if cmd != nil && i == cmdAt+1 && len(cmd.Verbs) > 0 && !strings.HasPrefix(w, "--") && w != "" && !isPlaceholder(w) {
				verbWord = w
			}
		}
		if cmd != nil {
			if inv.bare && inv.fenced && !bareOK {
				problems = append(problems, fmt.Sprintf("%s: a bare peerbus command in a fenced block; run it through the launcher", where))
			}
			allowed := slices.Clone(cmd.Flags)
			if verbWord != "" {
				j := slices.IndexFunc(cmd.Verbs, func(v cli.Verb) bool { return v.Name == verbWord })
				if j < 0 {
					problems = append(problems, fmt.Sprintf("%s: %s has no verb %q", where, cmd.Name, verbWord))
				} else {
					allowed = append(allowed, cmd.Verbs[j].Flags...)
				}
			}
			for _, f := range flags {
				if !slices.Contains(allowed, f) {
					problems = append(problems, fmt.Sprintf("%s: %s %s has no flag --%s", where, cmd.Name, verbWord, f))
				}
			}
		}
	}
	return problems
}

// checkBoundedPulls reports every pull of text that acks without a --limit.
// pull acks everything it prints and an agent reads it from a tool result
// that is cut short when it is long, so an unbounded acking pull could ack
// messages the agent never saw. --follow (a watcher) and --no-ack are left
// alone.
func checkBoundedPulls(path, text string) []string {
	var problems []string
	for _, inv := range invocations(text) {
		var cmd string
		flags := map[string]bool{}
		for _, raw := range inv.words {
			w := strings.Trim(raw, "[]")
			switch {
			case strings.HasPrefix(w, "--"):
				flags[strings.TrimPrefix(strings.SplitN(w, "=", 2)[0], "--")] = true
			case w == "" || isPlaceholder(w):
			case cmd == "":
				cmd = w
			}
		}
		if cmd == "pull" && !flags["follow"] && !flags["no-ack"] && !flags["limit"] {
			problems = append(problems, fmt.Sprintf("%s:%d: a pull that acks needs --limit, so the agent sees all it acks", path, inv.line))
		}
	}
	return problems
}

// checkTools reports every bus_ tool name of text that is not in names.
func checkTools(path, text string, names []string) []string {
	var problems []string
	for i, line := range strings.Split(text, "\n") {
		for _, tool := range toolRE.FindAllString(line, -1) {
			if !slices.Contains(names, tool) {
				problems = append(problems, fmt.Sprintf("%s:%d: unknown tool %s", path, i+1, tool))
			}
		}
	}
	return problems
}

// checkVariables reports every PEERBUS_ variable of text that known rejects.
func checkVariables(path, text string, known func(string) bool) []string {
	var problems []string
	for i, line := range strings.Split(text, "\n") {
		for _, v := range variableRE.FindAllString(line, -1) {
			if !known(v) {
				problems = append(problems, fmt.Sprintf("%s:%d: unknown variable %s", path, i+1, v))
			}
		}
	}
	return problems
}

// checkFiles reports every ${CLAUDE_PLUGIN_ROOT}/ path of text that is not a
// file under root.
func checkFiles(path, text, root string) []string {
	var problems []string
	for i, line := range strings.Split(text, "\n") {
		for _, m := range pluginPathRE.FindAllStringSubmatch(line, -1) {
			p := strings.TrimRight(m[1], ".,")
			if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(p))); err != nil {
				problems = append(problems, fmt.Sprintf("%s:%d: no file %s under the plugin root", path, i+1, p))
			}
		}
	}
	return problems
}

// checkFrontmatter checks the frontmatter of a skill whose directory is dir.
func checkFrontmatter(path, dir, text string) []string {
	lines := strings.Split(text, "\n")
	if len(lines) == 0 || lines[0] != "---" {
		return []string{path + ":1: the frontmatter must open on line 1"}
	}
	end := slices.Index(lines[1:], "---")
	if end < 0 {
		return []string{path + ": the frontmatter is never closed"}
	}
	var problems []string
	values := map[string]string{}
	for i, line := range lines[1 : end+1] {
		key, value, ok := strings.Cut(line, ":")
		if !ok || strings.HasPrefix(line, " ") {
			continue
		}
		value = strings.TrimSpace(value)
		values[key] = value
		if key == "description" {
			continue
		}
		if !strings.HasPrefix(value, `"`) && !strings.HasPrefix(value, "'") &&
			(strings.Contains(value, ": ") || strings.Contains(value, " #")) {
			problems = append(problems, fmt.Sprintf("%s:%d: %s is an unquoted value holding ': ' or ' #'; quote it", path, i+2, key))
		}
	}
	if values["name"] != dir {
		problems = append(problems, fmt.Sprintf("%s: name %q must equal the directory %q", path, values["name"], dir))
	}
	desc, ok := values["description"]
	switch {
	case !ok:
		problems = append(problems, path+": no description")
	default:
		unquoted, err := strconv.Unquote(desc)
		switch {
		case err != nil:
			problems = append(problems, path+": description must be a double-quoted string")
		case len(unquoted) >= 1536:
			problems = append(problems, fmt.Sprintf("%s: description is %d characters, the limit is 1,535", path, len(unquoted)))
		}
	}
	return problems
}

// goStringLiterals returns the text of every string literal of the non-test
// Go files under root.
func goStringLiterals(t *testing.T, root string) string {
	t.Helper()
	var b strings.Builder
	set := token.NewFileSet()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(set, p, nil, 0)
		if err != nil {
			return fmt.Errorf("parse %s: %w", p, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if s, err := strconv.Unquote(lit.Value); err == nil {
					b.WriteString(s)
					b.WriteByte('\n')
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// readFile reads path or fails the test.
func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestInvocationExtractor: the extractor finds the words of an invocation in
// every form a document spells one.
func TestInvocationExtractor(t *testing.T) {
	tests := []struct {
		name, text string
		want       [][]string
	}{
		{"fenced launcher form", "```sh\nPEERBUS_SESSION=<session> " + launcherForm + " status --json\n```\n", [][]string{{"status", "--json"}}},
		{"fenced bare", "```sh\npeerbus pull --json\n```\n", [][]string{{"pull", "--json"}}},
		{"inline span", "run `peerbus topic list` now\n", [][]string{{"topic", "list"}}},
		{"a pipe ends it", "```\npeerbus pull | head\n```\n", [][]string{{"pull"}}},
		{"&& ends it", "```\npeerbus status && echo ok\n```\n", [][]string{{"status"}}},
		{"a redirection ends it", "```\n" + launcherForm + " webhook set <url> < <secret-path>\n```\n", [][]string{{"webhook", "set", "<url>"}}},
		{"an output redirection ends it", "```\npeerbus pull >out 2>&1\n```\n", [][]string{{"pull"}}},
		{"a trailing comment ends it", "```\npeerbus pull # now\n```\n", [][]string{{"pull"}}},
		{"flag with value", "```\npeerbus send --topic=a/b <text>\n```\n", [][]string{{"send", "--topic=a/b", "<text>"}}},
		{"a closing parenthesis ends it", "```\n(peerbus pull)\n```\n", [][]string{{"pull"}}},
		{"no invocation", "the peerbus-setup skill and a [peerbus] header\n", nil},
		{"the launcher path is not the bare word", "see `" + launcherForm + "` only\n", [][]string{nil}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got [][]string
			for _, inv := range invocations(tc.text) {
				got = append(got, inv.words)
			}
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Errorf("invocations = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestInvocationChecks: each check of invocations passes a good line and
// fails the line that breaks it.
func TestInvocationChecks(t *testing.T) {
	cmds := cli.Commands()
	tests := []struct {
		name, text string
		bareOK     bool
		wantErr    string // empty: no problem
	}{
		{"known command, verb and flag", "`peerbus webhook set <url> --format standard`", false, ""},
		{"placeholders and a session prefix", "```sh\nPEERBUS_SESSION=<session> " + launcherForm + " send --to <login>/<session> <text>\n```", false, ""},
		{"a placeholder as the verb", "`peerbus session USE`", false, ""},
		{"prose after the word", "a line starting `peerbus plugin: the binary` is a problem", false, ""},
		{"unknown command", "`peerbus frobnicate`", false, "unknown command"},
		{"unknown verb", "`peerbus webhook launch`", false, "no verb"},
		{"unknown flag", "`peerbus status --bogus`", false, "no flag --bogus"},
		{"a verb's flag on another verb", "`peerbus webhook clear --format x`", false, "no flag --format"},
		{"bare in a fenced block", "```sh\npeerbus pull\n```", false, "bare peerbus"},
		{"bare in a fenced block of the snippet", "```sh\npeerbus pull\n```", true, ""},
		{"bare in prose", "`peerbus pull`", false, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := strings.Join(checkInvocations("f.md", tc.text, cmds, tc.bareOK), "\n")
			switch {
			case tc.wantErr == "" && got != "":
				t.Errorf("unexpected problems: %s", got)
			case tc.wantErr != "" && !strings.Contains(got, tc.wantErr):
				t.Errorf("problems = %q, want one holding %q", got, tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(got, "f.md:"):
				t.Errorf("problems = %q, want the file and line named", got)
			}
		})
	}
}

// TestBoundedPullCheck: a pull that acks must carry --limit; a follow and a
// pull without ack need none.
func TestBoundedPullCheck(t *testing.T) {
	tests := []struct {
		name, text string
		want       bool // a problem
	}{
		{"unbounded pull in a fenced block", "```sh\nPEERBUS_SESSION=<session> " + launcherForm + " pull --json\n```", true},
		{"unbounded bare pull in prose", "run `peerbus pull` now", true},
		{"bounded pull", "```sh\n" + launcherForm + " pull --json --limit 20\n```", false},
		{"bounded with =", "`peerbus pull --limit=5`", false},
		{"follow", "`peerbus pull --follow --json`", false},
		{"no ack", "`peerbus pull --no-ack`", false},
		{"another command", "`peerbus peers --json`", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := checkBoundedPulls("f.md", tc.text)
			if (len(got) > 0) != tc.want {
				t.Errorf("problems = %v, want a problem: %v", got, tc.want)
			}
		})
	}
}

// TestToolVariableAndFileChecks: an unknown tool, variable or file fails, and
// a known one passes.
func TestToolVariableAndFileChecks(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "real.md"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := checkTools("f.md", "use bus_send and bus_drain", []string{"bus_send", "bus_drain"}); len(got) != 0 {
		t.Errorf("known tools: %v", got)
	}
	if got := checkTools("f.md", "use bus_nothing", []string{"bus_send"}); len(got) != 1 {
		t.Errorf("unknown tool: got %v, want one problem", got)
	}
	known := func(v string) bool { return v == "PEERBUS_URL" }
	if got := checkVariables("f.md", "set PEERBUS_URL", known); len(got) != 0 {
		t.Errorf("known variable: %v", got)
	}
	if got := checkVariables("f.md", "set PEERBUS_NOPE", known); len(got) != 1 {
		t.Errorf("unknown variable: got %v, want one problem", got)
	}
	if got := checkFiles("f.md", "see ${CLAUDE_PLUGIN_ROOT}/real.md.", root); len(got) != 0 {
		t.Errorf("existing file: %v", got)
	}
	if got := checkFiles("f.md", "see ${CLAUDE_PLUGIN_ROOT}/missing.md", root); len(got) != 1 {
		t.Errorf("missing file: got %v, want one problem", got)
	}
}

// TestFrontmatterChecks: the frontmatter rules, each broken once.
func TestFrontmatterChecks(t *testing.T) {
	good := "---\nname: demo\ndescription: \"Use when: a thing\"\nallowed-tools: Bash(x *)\n---\nbody\n"
	tests := []struct {
		name, text, wantErr string
	}{
		{"good", good, ""},
		{"does not open on line 1", "\n" + good, "line 1"},
		{"never closed", "---\nname: demo\n", "never closed"},
		{"name differs from the directory", strings.Replace(good, "name: demo", "name: other", 1), "must equal the directory"},
		{"unquoted description", strings.Replace(good, `"Use when: a thing"`, "Use when: a thing", 1), "double-quoted"},
		{"unquoted value holding colon and space", strings.Replace(good, "Bash(x *)", "Bash(x: y)", 1), "unquoted value"},
		{"description too long", strings.Replace(good, "a thing", strings.Repeat("x", 1600), 1), "limit"},
		{"no description", "---\nname: demo\n---\n", "no description"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := strings.Join(checkFrontmatter("f.md", "demo", tc.text), "\n")
			if tc.wantErr == "" && got != "" {
				t.Errorf("unexpected problems: %s", got)
			}
			if tc.wantErr != "" && !strings.Contains(got, tc.wantErr) {
				t.Errorf("problems = %q, want one holding %q", got, tc.wantErr)
			}
		})
	}
}

// TestSkillsNameOnlyWhatExists: the real skills and the agents snippet name
// only commands, verbs, flags, tools, variables and files that exist.
func TestSkillsNameOnlyWhatExists(t *testing.T) {
	root := filepath.Join("..", "..")
	skills, err := filepath.Glob(filepath.Join(root, "skills", "*", "SKILL.md"))
	if err != nil || len(skills) == 0 {
		t.Fatalf("no skills found under %s: %v", root, err)
	}
	snippet := filepath.Join(root, "docs", "integrations", "agents-snippet.md")

	literals := goStringLiterals(t, root)
	var scripts strings.Builder
	for _, s := range []string{"peerbus", "install.sh"} {
		scripts.WriteString(readFile(t, filepath.Join(root, "scripts", s)))
	}
	known := func(v string) bool {
		return strings.Contains(literals, v) || regexp.MustCompile(`\$\{?`+v+`\b`).MatchString(scripts.String())
	}

	cmds := cli.Commands()
	names := mcp.ToolNames()
	var problems []string
	for _, p := range append(skills, snippet) {
		text := readFile(t, p)
		isSkill := p != snippet
		problems = append(problems, checkInvocations(p, text, cmds, !isSkill)...)
		problems = append(problems, checkBoundedPulls(p, text)...)
		problems = append(problems, checkTools(p, text, names)...)
		problems = append(problems, checkVariables(p, text, known)...)
		problems = append(problems, checkFiles(p, text, root)...)
		if isSkill {
			problems = append(problems, checkFrontmatter(p, filepath.Base(filepath.Dir(p)), text)...)
		}
	}
	for _, p := range problems {
		t.Error(p)
	}
}
