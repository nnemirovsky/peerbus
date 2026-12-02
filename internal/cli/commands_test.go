package cli

import (
	"flag"
	"io"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// usageFlag matches a flag as a usage line spells it.
var usageFlag = regexp.MustCompile(`--([a-z][a-z-]*)`)

// usageFlags returns the sorted, distinct flag names a usage line names.
func usageFlags(usage string) []string {
	var names []string
	for _, m := range usageFlag.FindAllStringSubmatch(usage, -1) {
		names = append(names, m[1])
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// usageProblems reports every flag set whose defined flags differ from the
// --names of its usage line.
func usageProblems(sets []flagSetInfo) []string {
	var problems []string
	for _, s := range sets {
		var defined []string
		s.fs.VisitAll(func(f *flag.Flag) { defined = append(defined, f.Name) })
		slices.Sort(defined)
		if named := usageFlags(s.usage); !slices.Equal(defined, named) {
			problems = append(problems, s.name+": defines "+strings.Join(defined, ",")+
				" but the usage line names "+strings.Join(named, ",")+": "+s.usage)
		}
	}
	return problems
}

// verbsOfUsage returns the alternatives right after the command's name in a
// usage line ("use|show|list|rm"), or none when the next word is an
// argument, a flag or a group.
func verbsOfUsage(usage string) []string {
	words := strings.Fields(usage)
	if len(words) < 2 || words[1][0] < 'a' || words[1][0] > 'z' {
		return nil
	}
	return strings.Split(words[1], "|")
}

// TestUsageNamesEveryFlag: for each command and verb, the flags its flag set
// defines are the flags its usage line names.
func TestUsageNamesEveryFlag(t *testing.T) {
	for _, c := range commands() {
		runs := [][]string{{"-h"}}
		for _, v := range c.verbs {
			runs = append(runs, []string{v, "-h"})
		}
		for _, args := range runs {
			sets := probe(c, args)
			if len(sets) == 0 && len(args) == 1 && len(c.verbs) > 0 {
				continue // a command with verbs builds no flag set before its verb
			}
			if len(sets) == 0 {
				t.Errorf("%s %v built no flag set", c.name, args)
			}
			for _, p := range usageProblems(sets) {
				t.Errorf("%s %v: %s", c.name, args, p)
			}
		}
	}
}

// TestUsageCheckFails: the check reports a flag that is defined and not in
// the usage line, and one that is in the line and not defined.
func TestUsageCheckFails(t *testing.T) {
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Bool("json", false, "")
	fs.Bool("extra", false, "")
	got := usageProblems([]flagSetInfo{{name: "x", usage: "x [--json] [--gone]", fs: fs}})
	if len(got) != 1 || !strings.Contains(got[0], "defines extra,json but the usage line names gone,json") {
		t.Fatalf("problems = %q", got)
	}
	if got := usageProblems([]flagSetInfo{{name: "x", usage: "x [--extra] [--json]", fs: fs}}); len(got) != 0 {
		t.Fatalf("matching usage reported %q", got)
	}
}

// TestLoginUsageNamesGitHubAPIURL: the help of login names the flag that
// docs/integrations/cli.md documents.
func TestLoginUsageNamesGitHubAPIURL(t *testing.T) {
	r := runCLI(t, newCLIEnv(t), "login", "-h")
	if !strings.Contains(r.stderr, "--github-api-url") {
		t.Fatalf("login -h: %q", r.stderr)
	}
	var usage strings.Builder
	Usage(&usage)
	if !strings.Contains(usage.String(), "--github-api-url") {
		t.Fatalf("the command list lacks --github-api-url:\n%s", usage.String())
	}
}

// TestCommandsHoldEveryCommand: Commands lists the table in order with its
// verbs and the flags of the flag sets.
func TestCommandsHoldEveryCommand(t *testing.T) {
	got := Commands()
	table := commands()
	if len(got) != len(table) {
		t.Fatalf("Commands has %d entries, the table %d", len(got), len(table))
	}
	byName := map[string]Command{}
	for i, c := range got {
		if c.Name != table[i].name {
			t.Errorf("entry %d is %q, the table has %q", i, c.Name, table[i].name)
		}
		byName[c.Name] = c
	}
	for _, name := range []string{
		"login", "logout", "status", "hmac", "session", "key", "peers", "topic", "subscribe",
		"unsubscribe", "send", "webhook", "mcp-config", "message", "verify", "pull",
	} {
		if _, ok := byName[name]; !ok {
			t.Errorf("Commands lacks %q", name)
		}
	}
	for _, name := range []string{"serve", "token", "audit", "adapter"} {
		if _, ok := byName[name]; ok {
			t.Errorf("Commands holds %q, which is no client command", name)
		}
	}
	if f := byName["status"].Flags; !slices.Contains(f, "session") || !slices.Contains(f, "json") {
		t.Errorf("status flags = %v", f)
	}
	if f := byName["mcp-config"].Flags; !slices.Contains(f, "name") || !slices.Contains(f, "session") {
		t.Errorf("mcp-config flags = %v", f)
	}
	if f := byName["login"].Flags; !slices.Contains(f, "github-api-url") {
		t.Errorf("login flags = %v", f)
	}
	if f := byName["pull"].Flags; !slices.Equal(f, []string{"follow", "json", "limit", "no-ack"}) {
		t.Errorf("pull flags = %v", f)
	}
	for _, c := range []struct {
		command, verb string
		flags         []string
	}{
		{"session", "use", []string{"dir"}},
		{"key", "init", []string{"comment", "file"}},
		{"key", "fetch", []string{"fresh"}},
		{"key", "show", nil},
		{"webhook", "set", []string{"encoding", "format", "header", "prefix"}},
		{"webhook", "show", []string{"json"}},
		{"message", "get", []string{"json"}},
		{"topic", "list", nil},
		{"hmac", "set", nil},
	} {
		var found *Verb
		for i, v := range byName[c.command].Verbs {
			if v.Name == c.verb {
				found = &byName[c.command].Verbs[i]
			}
		}
		if found == nil {
			t.Errorf("%s has no verb %q", c.command, c.verb)
			continue
		}
		if !slices.Equal(found.Flags, c.flags) {
			t.Errorf("%s %s flags = %v, want %v", c.command, c.verb, found.Flags, c.flags)
		}
	}
}

// TestVerbsEqualUsage: the verbs field of each table entry is the list of
// alternatives of its usage line, and a usage line with no such list has no
// verbs.
func TestVerbsEqualUsage(t *testing.T) {
	for _, c := range commands() {
		if want := verbsOfUsage(c.usage); !slices.Equal(c.verbs, want) {
			t.Errorf("%s: verbs %v, usage %q has %v", c.name, c.verbs, c.usage, want)
		}
	}
}
