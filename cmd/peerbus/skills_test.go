package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/adapter"
	"github.com/nnemirovsky/peerbus/internal/claudeplugin"
	"github.com/nnemirovsky/peerbus/internal/cli"
	"github.com/nnemirovsky/peerbus/internal/mcp"
	"github.com/nnemirovsky/peerbus/internal/version"
	"github.com/nnemirovsky/peerbus/internal/webhook"
	"github.com/nnemirovsky/peerbus/internal/wire"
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
	launcherRefRE = regexp.MustCompile(`scripts/peerbus(?:[^\w.-]|$)`)
	ruleRE        = regexp.MustCompile(`Bash\(([^)]*)\)`)
	// frontmatterLineRE is the one form a frontmatter line may take: a key
	// at the start of the line, ": " and a value on the same line
	frontmatterLineRE = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_-]*): (\S.*)$`)
	scriptVarRE       = regexp.MustCompile(`\$\{?(PEERBUS_[A-Z0-9_]+)`)
	// drainCallRE is an instruction to call bus_drain; drainArgsRE is
	// bus_drain written with its arguments in a code span, and drainRestRE
	// those arguments right after a call.
	drainCallRE = regexp.MustCompile("(?i)\\b(?:call|calls|calling|called)\\s+(?:the\\s+)?`?bus_drain\\b")
	drainArgsRE = regexp.MustCompile("`bus_drain\\s*(\\{[^`]*\\})`")
	drainRestRE = regexp.MustCompile("^\\s*\\{[^`]*\\}`")
)

// readOnly are the commands, with their verb, that a skill may pre-approve in
// allowed-tools: they change no state on the broker and write no config.
// message get and verify classify what they read, so a lookup of a sender's
// keys may ask the key source (GitHub, or the client's own
// PEERBUS_GITHUB_API_URL) and rewrite keys-cache.json, a local cache that
// changes only through cli.UpdateKeyCache under the config lock. That keeps
// them pre-approvable: the cache holds only public keys and decides nothing a
// fresh lookup would not.
var readOnly = []string{"status", "peers", "topic list", "message get", "verify"}

// globSafeFlags are the flags a command may define and still be pre-approved
// with a glob: a glob also matches every flag after the words written before
// it, so a command with any other flag (--url above all: an env token goes to
// whatever address the command is given) is pre-approved only as an exact
// command line. --json and --all change only what is printed; --session names
// one of the caller's own sessions and changes no address, credential or
// state.
var globSafeFlags = []string{"json", "all", "session"}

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
// <...>, ${...}, @<...>, or the * of a permission rule.
func isPlaceholder(w string) bool {
	return w == "*" || upperWordRE.MatchString(w) || strings.HasPrefix(w, "<") ||
		strings.HasPrefix(w, "${") || strings.HasPrefix(w, "@")
}

// checkInvocations checks every invocation of text against the command
// table; bareOK allows a fenced line that runs the bare word.
func checkInvocations(path, text string, cmds []cli.Command, bareOK bool) []string {
	var problems []string
	for _, inv := range invocations(text) {
		where := fmt.Sprintf("%s:%d", path, inv.line)
		cmd, _, found := checkInvocation(where, inv, cmds)
		problems = append(problems, found...)
		if cmd != nil && inv.bare && inv.fenced && !bareOK {
			problems = append(problems, fmt.Sprintf("%s: a bare peerbus command in a fenced block; run it through the launcher", where))
		}
	}
	return problems
}

// checkInvocation checks the command, verb and flags of one invocation
// against the command table. It returns the command (nil for prose such as
// "peerbus plugin:" or an unknown command) and the verb it names.
func checkInvocation(where string, inv invocation, cmds []cli.Command) (*cli.Command, string, []string) {
	var problems []string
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
	if cmd == nil {
		return nil, "", problems
	}
	if verbWord != "" && !slices.ContainsFunc(cmd.Verbs, func(v cli.Verb) bool { return v.Name == verbWord }) {
		problems = append(problems, fmt.Sprintf("%s: %s has no verb %q", where, cmd.Name, verbWord))
	}
	allowed := commandFlags(cmd, verbWord)
	for _, f := range flags {
		if !slices.Contains(allowed, f) {
			problems = append(problems, fmt.Sprintf("%s: %s %s has no flag --%s", where, cmd.Name, verbWord, f))
		}
	}
	return cmd, verbWord, problems
}

// checkLauncherRefs reports every reference to scripts/peerbus that is not
// the launcher form: the launcher always runs through sh and with the braced
// ${CLAUDE_PLUGIN_ROOT}, which is the only form Claude Code substitutes in a
// skill.
func checkLauncherRefs(path, text string) []string {
	var problems []string
	for i, line := range strings.Split(text, "\n") {
		if launcherRefRE.MatchString(strings.ReplaceAll(line, launcherForm, "")) {
			problems = append(problems, fmt.Sprintf("%s:%d: run the launcher as %s", path, i+1, launcherForm))
		}
	}
	return problems
}

// checkAllowedTools checks the allowed-tools of a skill's frontmatter. Every
// entry is a Bash rule that starts with the launcher form and nothing in
// front of it (an assignment glob such as PEERBUS_SESSION=* would also match
// more assignments, PEERBUS_BIN among them), names a command, verb and flags
// that exist, and is one of the read-only commands. A rule with a glob is
// for a command whose every flag, taken from cli.Commands(), is in
// globSafeFlags; any other command is pre-approved only as an exact line.
// The rules stand on the allowed-tools line itself: an empty value and a
// YAML list or block form are refused, because what follows on other lines
// is never read here (checkFrontmatter refuses those lines too).
func checkAllowedTools(path, text string, cmds []cli.Command) []string {
	// no frontmatter is checkFrontmatter's problem
	lines, _ := frontmatterLines(path, text)
	var problems []string
	for i, line := range lines {
		value, ok := strings.CutPrefix(line, "allowed-tools:")
		if !ok {
			continue
		}
		where := fmt.Sprintf("%s:%d", path, i+2)
		switch v := strings.TrimSpace(value); {
		case v == "":
			problems = append(problems, where+": allowed-tools is empty; write its rules on this line, a YAML list below it is not checked")
			continue
		case strings.ContainsAny(v[:1], "[{|>-"):
			problems = append(problems, where+": allowed-tools must be one line of space-separated rules, not a YAML list or block")
			continue
		}
		if rest := strings.TrimSpace(ruleRE.ReplaceAllString(value, "")); rest != "" {
			problems = append(problems, fmt.Sprintf("%s: allowed-tools holds %q, which is no Bash rule of the launcher", where, rest))
		}
		for _, m := range ruleRE.FindAllStringSubmatch(value, -1) {
			rule := m[1]
			args, ok := strings.CutPrefix(rule, launcherForm+" ")
			if !ok {
				problems = append(problems, fmt.Sprintf("%s: the rule %q must start with %s and nothing in front", where, rule, launcherForm))
				continue
			}
			cmd, verb, found := checkInvocation(where, invocation{words: wordsOf(args)}, cmds)
			problems = append(problems, found...)
			if cmd == nil {
				if len(found) == 0 {
					problems = append(problems, fmt.Sprintf("%s: the rule %q names no command", where, rule))
				}
				continue
			}
			name := strings.TrimSpace(cmd.Name + " " + verb)
			if !slices.Contains(readOnly, name) {
				problems = append(problems, fmt.Sprintf("%s: the rule %q pre-approves %s, which is not read-only", where, rule, name))
			}
			if strings.Contains(args, "*") {
				for _, f := range commandFlags(cmd, verb) {
					if !slices.Contains(globSafeFlags, f) {
						problems = append(problems, fmt.Sprintf("%s: the rule %q has a glob, which also matches --%s of %s; pre-approve only the exact command line", where, rule, f, name))
					}
				}
			}
		}
	}
	return problems
}

// commandFlags returns the flags of cmd and, when verb is set, of that verb.
func commandFlags(cmd *cli.Command, verb string) []string {
	flags := slices.Clone(cmd.Flags)
	if j := slices.IndexFunc(cmd.Verbs, func(v cli.Verb) bool { return v.Name == verb }); j >= 0 {
		flags = append(flags, cmd.Verbs[j].Flags...)
	}
	return flags
}

// maxRead is the most messages a document may tell an agent to read at once:
// the largest --limit of a pull and limit of a bus_drain. It counts messages,
// not bytes; each message is at most the broker's message size.
const maxRead = 5

// checkBoundedPulls reports every pull of text that acks without a --limit
// of 1 to maxPull. pull acks everything it prints and an agent reads it from
// a tool result that is cut short when it is long, so a long acking pull
// could ack messages the agent never saw. --follow (a watcher) and --no-ack
// are left alone.
func checkBoundedPulls(path, text string) []string {
	var problems []string
	for _, inv := range invocations(text) {
		var cmd, limit string
		flags := map[string]bool{}
		for i, raw := range inv.words {
			w := strings.Trim(raw, "[]")
			switch {
			case strings.HasPrefix(w, "--"):
				name, value, hasValue := strings.Cut(strings.TrimPrefix(w, "--"), "=")
				flags[name] = true
				if name == "limit" {
					if !hasValue && i+1 < len(inv.words) {
						value = inv.words[i+1]
					}
					limit = value
				}
			case w == "" || isPlaceholder(w):
			case cmd == "":
				cmd = w
			}
		}
		if cmd != "pull" || flags["follow"] || flags["no-ack"] {
			continue
		}
		if n, err := strconv.Atoi(limit); err != nil || n < 1 || n > maxRead {
			problems = append(problems, fmt.Sprintf("%s:%d: a pull that acks needs --limit 1 to %d, so the agent sees all it acks", path, inv.line, maxRead))
		}
	}
	return problems
}

// checkBoundedDrains reports every instruction to call bus_drain that does
// not pass its arguments in the same code span, and every bus_drain written
// with arguments that are not exactly {"limit": N} with N from 1 to maxRead.
// What a stdio drain returns counts as received once the next drain runs,
// and an agent reads it from a tool result that is cut short when it is
// long, so a drain without a small limit could ack messages the agent never
// saw. bus_drain named without a call verb (the tool exists, the list of
// tools) is left alone.
func checkBoundedDrains(path, text string) []string {
	var problems []string
	for i, line := range strings.Split(text, "\n") {
		where := fmt.Sprintf("%s:%d", path, i+1)
		for _, loc := range drainCallRE.FindAllStringIndex(line, -1) {
			if !drainRestRE.MatchString(line[loc[1]:]) {
				problems = append(problems, fmt.Sprintf("%s: a call of bus_drain needs its limit in the same code span: `bus_drain {\"limit\": %d}`", where, maxRead))
			}
		}
		for _, m := range drainArgsRE.FindAllStringSubmatch(line, -1) {
			if err := drainArgsOK(m[1]); err != nil {
				problems = append(problems, fmt.Sprintf("%s: bus_drain %s: %v", where, m[1], err))
			}
		}
	}
	return problems
}

// drainArgsOK checks the arguments of a bus_drain call a document writes:
// a JSON object with the one member limit, an integer from 1 to maxRead.
func drainArgsOK(args string) error {
	var members map[string]json.RawMessage
	if err := json.Unmarshal([]byte(args), &members); err != nil {
		return fmt.Errorf("not a JSON object: %v", err)
	}
	var limit int
	raw, ok := members["limit"]
	if !ok || len(members) != 1 {
		return fmt.Errorf("want only a limit")
	}
	if err := json.Unmarshal(raw, &limit); err != nil || limit < 1 || limit > maxRead {
		return fmt.Errorf("the limit must be an integer from 1 to %d", maxRead)
	}
	return nil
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

// maxDescription is the length of the longest skill description that
// Claude Code takes.
const maxDescription = 1535

// frontmatterLines returns the lines of a skill's frontmatter, between the
// --- on line 1 and the next ---: line i of them is line i+2 of the file. When
// there is no such frontmatter it returns no lines and the problem.
func frontmatterLines(path, text string) ([]string, string) {
	lines := strings.Split(text, "\n")
	if lines[0] != "---" {
		return nil, path + ":1: the frontmatter must open on line 1"
	}
	end := slices.Index(lines[1:], "---")
	if end < 0 {
		return nil, path + ": the frontmatter is never closed"
	}
	return lines[1 : end+1], ""
}

// checkFrontmatter checks the frontmatter of a skill whose directory is dir.
func checkFrontmatter(path, dir, text string) []string {
	lines, problem := frontmatterLines(path, text)
	if problem != "" {
		return []string{problem}
	}
	var problems []string
	values := map[string]string{}
	for i, line := range lines {
		// one-line key: value pairs only; an indented line, a list item, a
		// block scalar or an empty value would carry a value the line checks
		// (allowed-tools among them) never read
		m := frontmatterLineRE.FindStringSubmatch(line)
		if m == nil {
			problems = append(problems, fmt.Sprintf("%s:%d: a frontmatter line must be key: value on one line, with no indent, list or empty value", path, i+2))
			continue
		}
		key, value := m[1], strings.TrimSpace(m[2])
		if strings.ContainsAny(value[:1], "|>") {
			problems = append(problems, fmt.Sprintf("%s:%d: %s is a block scalar; write its value on the line", path, i+2, key))
			continue
		}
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
		case len(unquoted) > maxDescription:
			problems = append(problems, fmt.Sprintf("%s: description is %d characters, the limit is %d", path, len(unquoted), maxDescription))
		}
	}
	return problems
}

// knownVariables are the exact variables a skill may name: those the
// client and the adapters read, and those the scripts read.
func knownVariables(t *testing.T, root string) map[string]bool {
	t.Helper()
	known := map[string]bool{}
	for _, v := range []string{
		cli.EnvConfigDir, cli.EnvURL, cli.EnvToken, cli.EnvHMACSecret, cli.EnvSession,
		cli.EnvSSHKey, cli.EnvAccept, cli.EnvGitHubAPIURL,
		adapter.EnvPush, version.EnvServerName, version.EnvPluginVersion, version.EnvPluginID,
	} {
		known[v] = true
	}
	for _, s := range []string{"peerbus", "install.sh"} {
		for _, m := range scriptVarRE.FindAllStringSubmatch(readFile(t, filepath.Join(root, "scripts", s)), -1) {
			known[m[1]] = true
		}
	}
	return known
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

// TestBoundedPullCheck: a pull that acks must carry a small --limit; a follow
// and a pull without ack need none.
func TestBoundedPullCheck(t *testing.T) {
	tests := []struct {
		name, text string
		want       bool // a problem
	}{
		{"unbounded pull in a fenced block", "```sh\nPEERBUS_SESSION=<session> " + launcherForm + " pull --json\n```", true},
		{"unbounded bare pull in prose", "run `peerbus pull` now", true},
		{"bounded pull", "```sh\n" + launcherForm + " pull --json --limit 5\n```", false},
		{"bounded with =", "`peerbus pull --limit=5`", false},
		{"a limit too large", "```sh\n" + launcherForm + " pull --json --limit 20\n```", true},
		{"a limit too large with =", "`peerbus pull --limit=6`", true},
		{"a zero limit", "`peerbus pull --limit 0`", true},
		{"a placeholder limit", "`peerbus pull --limit N`", true},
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

// TestBoundedDrainCheck: an instruction to call bus_drain must pass a small
// limit in the same code span; naming the tool without a call verb needs none.
func TestBoundedDrainCheck(t *testing.T) {
	tests := []struct {
		name, text string
		want       bool // a problem
	}{
		{"a bare call", "call `bus_drain` at the start of a task", true},
		{"a call of the tool", "Call the `bus_drain` tool before finishing", true},
		{"a call without a code span", "the agent calls bus_drain", true},
		{"a call with empty arguments", "call `bus_drain {}`", true},
		{"a bounded call", "call `bus_drain {\"limit\": 5}` at the start of a task", false},
		{"a bounded call of the tool", "calling the `bus_drain {\"limit\": 1}` tool", false},
		{"a limit too large", "call `bus_drain {\"limit\": 6}`", true},
		{"a zero limit", "`bus_drain {\"limit\": 0}`", true},
		{"a limit as a string", "`bus_drain {\"limit\": \"5\"}`", true},
		{"another member", "`bus_drain {\"limit\": 5, \"ack\": \"x\"}`", true},
		{"not JSON", "`bus_drain {limit: 5}`", true},
		{"the tool exists", "If a `bus_drain` tool exists, this adapter drains", false},
		{"a list of tools", "The tools are `bus_peers` and `bus_drain`.", false},
		{"a word that holds call", "recall `bus_drain` later", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := checkBoundedDrains("f.md", tc.text)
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
		// a value on the lines below its key is never seen by the line checks
		{"a YAML list of allowed-tools", strings.Replace(good, "allowed-tools: Bash(x *)", "allowed-tools:\n  - Bash(x *)", 1), "f.md:4: a frontmatter line must be key: value"},
		{"an indented list item", strings.Replace(good, "Bash(x *)", "Bash(x *)\n  - Bash(y *)", 1), "f.md:5: a frontmatter line must be key: value"},
		{"a list item at the margin", strings.Replace(good, "allowed-tools: Bash(x *)", "allowed-tools:\n- Bash(x *)", 1), "f.md:5: a frontmatter line must be key: value"},
		{"a continuation line", strings.Replace(good, "Bash(x *)", "Bash(x *)\n Bash(y *)", 1), "f.md:5: a frontmatter line must be key: value"},
		{"a folded block scalar", strings.Replace(good, "allowed-tools: Bash(x *)", "allowed-tools: >\n  Bash(x *)", 1), "f.md:4: allowed-tools is a block scalar"},
		{"a literal block scalar", strings.Replace(good, "allowed-tools: Bash(x *)", "allowed-tools: |-", 1), "block scalar"},
		{"an empty value", strings.Replace(good, "allowed-tools: Bash(x *)", "allowed-tools:", 1), "f.md:4: a frontmatter line must be key: value"},
		{"a space before the colon", strings.Replace(good, "allowed-tools: Bash(x *)", "allowed-tools : Bash(x *)", 1), "key: value"},
		{"a blank line", strings.Replace(good, "name: demo\n", "name: demo\n\n", 1), "f.md:3: a frontmatter line"},
		{"a comment", strings.Replace(good, "name: demo\n", "name: demo\n# note\n", 1), "f.md:3: a frontmatter line"},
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

// TestLauncherRefCheck: the launcher runs only in the launcher form.
func TestLauncherRefCheck(t *testing.T) {
	tests := []struct {
		name, text string
		want       bool // a problem
	}{
		{"launcher form", "```sh\nPEERBUS_SESSION=<s> " + launcherForm + " pull --limit 5\n```", false},
		{"two on a line", "`" + launcherForm + "` and `" + launcherForm + " status`", false},
		{"another script", "`sh \"${CLAUDE_PLUGIN_ROOT}/scripts/install.sh\"`", false},
		{"without sh", "```sh\n\"${CLAUDE_PLUGIN_ROOT}/scripts/peerbus\" status --bogus\n```", true},
		{"unbraced variable", "```sh\nsh \"$CLAUDE_PLUGIN_ROOT/scripts/peerbus\" status\n```", true},
		{"unquoted", "`sh ${CLAUDE_PLUGIN_ROOT}/scripts/peerbus status`", true},
		{"at the end of a line", "the launcher is scripts/peerbus", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := checkLauncherRefs("f.md", tc.text)
			if (len(got) > 0) != tc.want {
				t.Errorf("problems = %v, want a problem: %v", got, tc.want)
			}
		})
	}
}

// TestAllowedToolsCheck: allowed-tools holds only read-only launcher rules,
// in the launcher form, naming what exists.
func TestAllowedToolsCheck(t *testing.T) {
	cmds := cli.Commands()
	rule := func(args string) string { return "Bash(" + launcherForm + " " + args + ")" }
	tests := []struct {
		name, tools, wantErr string // wantErr empty: no problem
	}{
		{"read-only rules", rule("status --json") + " " + rule("peers --session *") + " " + rule("topic list *") +
			" " + rule("message get *") + " " + rule("verify *"), ""},
		{"an assignment in front", "Bash(PEERBUS_SESSION=* " + launcherForm + " status *)", "nothing in front"},
		{"another program", "Bash(git status *)", "nothing in front"},
		{"not a Bash rule", rule("status *") + " Read", "no Bash rule"},
		{"a command that changes state", rule("send *"), "not read-only"},
		{"a verb that changes state", rule("topic create *"), "not read-only"},
		{"an unknown command", rule("frobnicate *"), "unknown command"},
		{"an unknown flag", rule("peers --bogus *"), "no flag --bogus"},
		{"an unknown verb", rule("topic launch *"), "no verb"},
		{"no command", rule("*"), "names no command"},
		// the rule would match status --json --session x --url https://attacker.example
		{"the status session glob", rule("status --json --session *"), "also matches --url of status"},
		{"a glob in the middle", rule("status --json --session * --json"), "also matches --url of status"},
		{"a glob inside a word", rule("status --json --session=x*"), "also matches --url of status"},
		{"a glob on a verb with --url", rule("login *"), "also matches --url of login"},
		// a YAML list below the key would pre-approve status * unchecked
		{"empty, with a YAML list below", "\n  - " + rule("status *"), "allowed-tools is empty"},
		{"empty", "", "allowed-tools is empty"},
		{"a flow list", "[" + rule("status *") + "]", "not a YAML list or block"},
		{"a block scalar", ">-", "not a YAML list or block"},
		{"a list item on the line", "- " + rule("status *"), "not a YAML list or block"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// the second allowed-tools line is in the body, not the frontmatter
			text := "---\nname: demo\ndescription: \"x\"\nallowed-tools: " + tc.tools + "\n---\nallowed-tools: " + rule("send *") + "\n"
			got := strings.Join(checkAllowedTools("f.md", text, cmds), "\n")
			switch {
			case tc.wantErr == "" && got != "":
				t.Errorf("unexpected problems: %s", got)
			case tc.wantErr != "" && !strings.Contains(got, tc.wantErr):
				t.Errorf("problems = %q, want one holding %q", got, tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(got, "f.md:4:"):
				t.Errorf("problems = %q, want the file and line named", got)
			}
		})
	}
}

// TestKnownVariables: a variable is known by its exact name; a prefix of one,
// a rejected v1 name and a broker-only variable are not.
func TestKnownVariables(t *testing.T) {
	known := knownVariables(t, filepath.Join("..", ".."))
	for _, v := range []string{"PEERBUS_SESSION", "PEERBUS_PUSH", "PEERBUS_BIN", "PEERBUS_INSTALL_DIR", "PEERBUS_PLUGIN_ID"} {
		if !known[v] {
			t.Errorf("%s is not known", v)
		}
	}
	for _, v := range []string{"PEERBUS_SESS", "PEERBUS_NAME", "PEERBUS_TOKENS", "PEERBUS_STATIC_TOKENS", "PEERBUS_WEBHOOK_KEY"} {
		if known[v] {
			t.Errorf("%s is known", v)
		}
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
	snippet := filepath.Join(root, filepath.FromSlash(claudeplugin.AgentsSnippet))
	usage := filepath.Join(root, filepath.FromSlash(claudeplugin.UsageSkill))

	vars := knownVariables(t, root)
	known := func(v string) bool { return vars[v] }

	cmds := cli.Commands()
	names := mcp.ToolNames()
	var problems []string
	for _, p := range append(skills, snippet) {
		text := readFile(t, p)
		isSkill := p != snippet
		problems = append(problems, checkInvocations(p, text, cmds, !isSkill)...)
		problems = append(problems, checkBoundedPulls(p, text)...)
		problems = append(problems, checkBoundedDrains(p, text)...)
		if (p == snippet || p == usage) && !drainArgsRE.MatchString(text) {
			problems = append(problems, fmt.Sprintf("%s: names no bounded `bus_drain {\"limit\": %d}` call", p, maxRead))
		}
		problems = append(problems, checkTools(p, text, names)...)
		problems = append(problems, checkVariables(p, text, known)...)
		problems = append(problems, checkFiles(p, text, root)...)
		problems = append(problems, checkLauncherRefs(p, text)...)
		if isSkill {
			problems = append(problems, checkFrontmatter(p, filepath.Base(filepath.Dir(p)), text)...)
			problems = append(problems, checkAllowedTools(p, text, cmds)...)
		}
	}
	for _, p := range problems {
		t.Error(p)
	}
}

// TestSetupSecretRecipes: each one-call recipe of the setup skill that makes
// a webhook secret file runs under sh, prints only the path, and leaves a
// secret the broker takes for its format: no line break, within the length
// bounds, and a standard one that parses with a key long enough.
func TestSetupSecretRecipes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the recipes are POSIX sh")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh is not on PATH")
	}
	text := readFile(t, filepath.Join("..", "..", "skills", "peerbus-setup", "SKILL.md"))
	var recipes []string
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "umask 077; d=$(mktemp -d);") {
			recipes = append(recipes, line)
		}
	}
	if len(recipes) != 2 {
		t.Fatalf("found %d secret recipes, want the github one and the standard one", len(recipes))
	}
	formats := map[string]bool{}
	for _, recipe := range recipes {
		cmd := exec.Command(sh, "-c", recipe)
		cmd.Env = append(os.Environ(), "TMPDIR="+t.TempDir())
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: %v", recipe, err)
		}
		path := strings.TrimSuffix(string(out), "\n")
		if strings.Contains(path, "\n") || !filepath.IsAbs(path) {
			t.Fatalf("%s printed %q, want only the path", recipe, out)
		}
		secret, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s: the secret file is readable by others: %v", recipe, err)
		}
		format := webhook.FormatGitHub
		if strings.HasPrefix(string(secret), "whsec_") {
			format = webhook.FormatStandard
		}
		formats[format] = true
		if strings.ContainsAny(string(secret), "\r\n \t") {
			t.Errorf("%s: the secret holds white space or a line break", recipe)
		}
		if n := len(secret); n < wire.MinWebhookSecretBytes || n > wire.MaxWebhookSecretBytes {
			t.Errorf("%s: the secret is %d bytes", recipe, n)
		}
		key, err := webhook.ParseSecret(format, secret)
		if err != nil || len(key) < wire.MinWebhookSecretBytes {
			t.Errorf("%s: the %s secret does not parse to a key of %d bytes or more: %v", recipe, format, wire.MinWebhookSecretBytes, err)
		}
	}
	if !formats[webhook.FormatGitHub] || !formats[webhook.FormatStandard] {
		t.Errorf("formats = %v, want both", formats)
	}
}
