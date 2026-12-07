package adapter

import (
	"errors"
	"fmt"
	"os"
	"path"
	"strings"

	"github.com/nnemirovsky/peerbus/internal/version"
)

// Whether the cc adapter pushes.
//
// Claude Code drops a notifications/claude/channel notification without a word
// when the session did not load the server as a channel: it was started
// without --dangerously-load-development-channels naming it, in print mode,
// through the Agent SDK, or with channels off by policy. The adapter is
// started from .mcp.json (or by the plugin) in every one of those cases, and
// a push that nobody sees is a message that was acked and lost. So push is
// opt-in: it is on only when the user said so (PEERBUS_PUSH) or when the
// nearest Claude Code process above the adapter carries the development
// channel flag for this server, in the entry kind that matches the launch:
// exactly plugin:<plugin>@<marketplace> of this plugin when the plugin's
// launcher started the adapter (it sets version.EnvPluginVersion, and
// version.EnvPluginID to the plugin's own id), server:<name> otherwise.
// Claude Code registers a server: entry only for a .mcp.json server and a
// plugin: entry only for the plugin of that id, so the adapter pushes exactly
// when Claude Code listens: an entry with another marketplace (a typo, a fork,
// a second copy of the plugin) names a plugin that is not this one. Under the
// plugin without a usable id push is off.
// --channels alone never turns push on: it registers only what the
// organization's allowlist lists, and peerbus is not on it. Otherwise the
// adapter attaches nothing, acks nothing and serves bus_drain like the
// generic adapter does.
//
// The nearest Claude Code process is the one that started the adapter from
// its .mcp.json. A Claude Code run started from
// inside a channel session (a `claude -p` in its Bash tool) has the channel
// session further up, and that session's flag says nothing about the run
// in between, which did not load the channel. So the walk ends at the first
// Claude Code process, flag or not. A process that is not Claude Code (an env,
// a secret launcher, a shell) is looked through. Whenever the answer is in
// doubt push is off: off loses nothing, on acks what nobody saw.

// EnvPush forces the push mode of the cc adapter: 1, true or on for push, 0,
// false or off for none. Unset or empty means detect.
const EnvPush = "PEERBUS_PUSH"

// maxAncestors is how many processes above the adapter are looked at: the
// adapter may be started through a wrapper (an env or a secret launcher).
const maxAncestors = 5

// devFlag is the option of Claude Code that turns push on: the development
// flag alone.
const devFlag = "--dangerously-load-development-channels"

// allowlistFlag registers only what the organization's allowlist lists. It is
// scanned for the reason of a decision and never turns push on.
const allowlistFlag = "--channels"

// claudeName is the name Claude Code is started as, and the name of the
// script a JavaScript runtime runs for it.
const claudeName = "claude"

// claudePackage is the npm package of Claude Code: a runtime that runs a
// script from inside it is Claude Code too.
const claudePackage = "@anthropic-ai/claude-code/"

// procReader reads one process: its parent and its argument vector. An error
// means the process cannot be read (it is gone, or not ours to read).
type procReader func(pid int) (ppid int, argv []string, err error)

// PushDecision is the push mode of a cc adapter and the reason for it, in a
// form fit for a log line: it never carries a command line.
type PushDecision struct {
	On     bool
	Reason string
	// PluginVersion is the version of the plugin whose launcher started the
	// adapter, empty outside the plugin. PluginID is the plugin's id when it
	// is a valid <plugin>@<marketplace>, empty otherwise: a malformed id is
	// never repeated.
	PluginVersion string
	PluginID      string
}

// DecidePush decides, once, whether the cc adapter pushes. An explicit
// PEERBUS_PUSH always wins; otherwise the processes above this one are
// looked at. It fails only on a value of PEERBUS_PUSH or PEERBUS_SERVER_NAME
// that cannot be understood: a process that cannot be read means push is off.
// The plugin's variables are read once, here, and carried in the decision.
func DecidePush(getenv func(string) string) (PushDecision, error) {
	return decidePush(getenv, systemProcReader(), os.Getppid())
}

// decidePush is DecidePush over a reader and the parent pid it starts from. A
// nil reader is a platform without detection.
func decidePush(getenv func(string) string, read procReader, ppid int) (PushDecision, error) {
	forced, on, err := parsePushEnv(getenv(EnvPush))
	if err != nil {
		return PushDecision{}, err
	}
	pluginVersion, id := version.Plugin(getenv)
	d := PushDecision{PluginVersion: pluginVersion}
	if pluginVersion != "" && validPluginID(id) {
		d.PluginID = id
	}
	if forced {
		d.On, d.Reason = on, EnvPush+"="+strings.TrimSpace(getenv(EnvPush))
		return d, nil
	}
	name := strings.TrimSpace(getenv(version.EnvServerName))
	if name == "" {
		name = version.DefaultServerName
	}
	if err := validateServerName(name); err != nil {
		return PushDecision{}, fmt.Errorf("%s: %w", version.EnvServerName, err)
	}
	switch {
	case read == nil:
		d.Reason = "detection is not available on this platform"
	case pluginVersion != "" && id == "":
		d.Reason = fmt.Sprintf("this adapter runs under the plugin, but %s is unset: the launcher could not tell "+
			"which marketplace the plugin came from, so no channel entry is known to name it; start with %s=1 to push anyway",
			version.EnvPluginID, EnvPush)
	case pluginVersion != "" && d.PluginID == "":
		d.Reason = fmt.Sprintf("%s is not <plugin>@<marketplace>: no channel entry is known to name this plugin",
			version.EnvPluginID)
	default:
		found := detectPush(read, ppid, launch{server: name, pluginID: d.PluginID})
		d.On, d.Reason = found.On, found.Reason
	}
	return d, nil
}

// launch is how the adapter was started, as far as the channel entries go:
// the server name a server: entry gives and, under the plugin, the plugin's
// own id (<plugin>@<marketplace>), empty outside it. DecidePush returns
// before the walk under the plugin without a valid id.
type launch struct {
	server   string
	pluginID string
}

// plugin reports whether the plugin's launcher started the adapter.
func (l launch) plugin() bool { return l.pluginID != "" }

// pluginName is the plugin part of the plugin's id.
func (l launch) pluginName() string {
	name, _, _ := strings.Cut(l.pluginID, "@")
	return name
}

// entryMatch is what one entry of a channel flag says about this adapter.
type entryMatch int

const (
	matchNone        entryMatch = iota
	matchThis                   // names this adapter in the kind of its launch
	matchOtherKind              // names this server in the other kind
	matchOtherMarket            // under the plugin: this plugin's name from another marketplace
)

// match reads one entry of a channel flag. Outside the plugin server:<server>
// is this adapter and plugin:<server>@<any marketplace> the other kind. Under
// the plugin only plugin:<id> exactly is this adapter; the plugin's name with
// another marketplace is another plugin (Claude Code registers no channel
// for this one), and server:<server> the other kind.
func (l launch) match(entry string) entryMatch {
	if n, ok := strings.CutPrefix(entry, "server:"); ok {
		switch {
		case n != l.server:
			return matchNone
		case l.plugin():
			return matchOtherKind
		}
		return matchThis
	}
	rest, ok := strings.CutPrefix(entry, "plugin:")
	if !ok {
		return matchNone
	}
	n, market, found := strings.Cut(rest, "@")
	switch {
	case !found || market == "":
		return matchNone
	case !l.plugin() && n == l.server:
		return matchOtherKind
	case !l.plugin():
		return matchNone
	case rest == l.pluginID:
		return matchThis
	case n == l.pluginName():
		return matchOtherMarket
	}
	return matchNone
}

// parsePushEnv reads PEERBUS_PUSH. forced is false for an unset or empty
// value; on is then meaningless.
func parsePushEnv(v string) (forced, on bool, err error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "":
		return false, false, nil
	case "1", "true", "on":
		return true, true, nil
	case "0", "false", "off":
		return true, false, nil
	}
	return false, false, fmt.Errorf("%s must be 1, true or on (push), 0, false or off (no push), or unset (detect the channel flag); got %q",
		EnvPush, v)
}

// validateServerName rejects a name that could never be the key of a server in
// .mcp.json or that would confuse the entries of the channel flag.
func validateServerName(name string) error {
	if strings.ContainsFunc(name, badNameRune) {
		return errors.New("must be the name of the server in .mcp.json: no whitespace, ':', '@' or ','")
	}
	return nil
}

// badNameRune is a rune that no server, plugin or marketplace name of a
// channel entry holds.
func badNameRune(r rune) bool { return r <= ' ' || r == 0x7f || r == ':' || r == '@' || r == ',' }

// validPluginID reports whether id is <plugin>@<marketplace>, two names that
// are not empty and hold no rune a channel entry could not carry.
func validPluginID(id string) bool {
	name, market, found := strings.Cut(id, "@")
	return found && name != "" && market != "" && !strings.ContainsFunc(name, badNameRune) && !strings.ContainsFunc(market, badNameRune)
}

// detectPush walks up from pid, at most maxAncestors processes, to the
// nearest Claude Code process (isClaudeCode) and reads its command line. Push
// is on when it carries the development flag with an entry that names this
// adapter in the kind that matches the launch (launch.match: plugin:<id>
// exactly under the plugin, server:<server> when not) and the run is
// interactive. The walk looks through the processes that are not Claude
// Code and carry no development flag. Everything else ends it with push
// off: Claude Code without the flag, a channel flag on a process that is not
// recognised as Claude Code (its name is all there is to go by, and a guess
// is not enough to push), an error, or no Claude Code within maxAncestors.
func detectPush(read procReader, pid int, l launch) PushDecision {
	for range maxAncestors {
		if pid <= 0 {
			break
		}
		ppid, argv, err := read(pid)
		if err != nil {
			return PushDecision{Reason: fmt.Sprintf("no Claude Code process found (process %d could not be read)", pid)}
		}
		f := scanChannelFlags(argv, l)
		if !isClaudeCode(argv) {
			if f.present {
				return PushDecision{Reason: fmt.Sprintf("the channel flag on pid %d is on a process that is not recognised as Claude Code", pid)}
			}
			pid = ppid
			continue
		}
		switch {
		case f.nonInteractive:
			return PushDecision{Reason: fmt.Sprintf("Claude Code on pid %d is a non-interactive run (-p/--print)", pid)}
		case !f.present && f.channels.named():
			return PushDecision{Reason: fmt.Sprintf("--channels names the server %q on pid %d, but only --dangerously-load-development-channels turns push on; "+
				"where an organization allowlist registers the plugin, start with %s=1", l.server, pid, EnvPush)}
		case !f.present:
			return PushDecision{Reason: fmt.Sprintf("no channel flag on Claude Code (pid %d)", pid)}
		case !f.dev.has(matchThis) && f.dev.has(matchOtherMarket):
			return PushDecision{Reason: fmt.Sprintf("the channel flag on pid %d names the plugin %s from another marketplace; this adapter is the plugin %s",
				pid, l.pluginName(), l.pluginID)}
		case !f.dev.has(matchThis) && f.dev.has(matchOtherKind) && l.plugin():
			return PushDecision{Reason: fmt.Sprintf("server:%s names a .mcp.json server; this adapter runs under the plugin (pid %d)", l.server, pid)}
		case !f.dev.has(matchThis) && f.dev.has(matchOtherKind):
			return PushDecision{Reason: fmt.Sprintf("plugin:%s names a plugin; this adapter runs from .mcp.json (pid %d)", l.server, pid)}
		case !f.dev.has(matchThis) && l.plugin():
			return PushDecision{Reason: fmt.Sprintf("the channel flag on pid %d does not name the plugin %s", pid, l.pluginID)}
		case !f.dev.has(matchThis):
			return PushDecision{Reason: fmt.Sprintf("the channel flag on pid %d does not name the server %q", pid, l.server)}
		}
		return PushDecision{On: true, Reason: fmt.Sprintf("channel flag found on pid %d", pid)}
	}
	return PushDecision{Reason: "no Claude Code process found"}
}

// isClaudeCode reports whether an argument vector is that of Claude Code:
// argv[0] is named claude (the native build, or the npm one started through
// its link), or argv[0] is a JavaScript runtime (node, bun, deno) and one of
// its arguments is a script named claude or a file of the Claude Code npm
// package. The runtime's own options may come before the script, so every
// argument is looked at: taking a process for Claude Code that is not one
// can only end the walk with push off.
func isClaudeCode(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	name := baseName(argv[0])
	if name == claudeName {
		return true
	}
	if !strings.HasPrefix(name, "node") && name != "bun" && name != "deno" {
		return false
	}
	for _, arg := range argv[1:] {
		if baseName(arg) == claudeName || strings.Contains(arg, claudePackage) {
			return true
		}
	}
	return false
}

// baseName is the last element of a path in a command line. The readers
// exist on unix only, where the separator is a slash.
func baseName(p string) string {
	return path.Base(p)
}

// matchSet is the set of entryMatch values the entries of one flag gave.
type matchSet uint8

// with returns the set with m in it.
func (s matchSet) with(m entryMatch) matchSet { return s | 1<<m }

// has reports whether an entry gave m.
func (s matchSet) has(m entryMatch) bool { return s&(1<<m) != 0 }

// named reports whether an entry named this server or plugin, in any kind and
// from any marketplace.
func (s matchSet) named() bool { return s&^(1<<matchNone) != 0 }

// flagScan is what a command line says about channels.
type flagScan struct {
	present        bool     // the development flag, naming anything
	dev            matchSet // what the entries of the development flag say
	channels       matchSet // what the entries of --channels say
	nonInteractive bool     // -p or --print is an argument of its own
}

// scanChannelFlags reads an argument vector for the channel flags in both of
// their forms, `--flag value [value...]` (entries run to the next argument
// that starts with a dash) and `--flag=value`. Each entry is read by
// launch.match.
func scanChannelFlags(argv []string, l launch) flagScan {
	var s flagScan
	entry := func(flag, e string) {
		if flag == allowlistFlag {
			s.channels = s.channels.with(l.match(e))
			return
		}
		s.dev = s.dev.with(l.match(e))
	}
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		if arg == "-p" || arg == "--print" {
			s.nonInteractive = true
			continue
		}
		for _, flag := range [...]string{devFlag, allowlistFlag} {
			switch {
			case arg == flag:
				s.present = s.present || flag != allowlistFlag
				for i+1 < len(argv) && !strings.HasPrefix(argv[i+1], "-") {
					i++
					entry(flag, argv[i])
				}
			case strings.HasPrefix(arg, flag+"="):
				s.present = s.present || flag != allowlistFlag
				entry(flag, strings.TrimPrefix(arg, flag+"="))
			}
		}
	}
	return s
}
