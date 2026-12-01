package adapter

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// Whether the cc adapter pushes.
//
// Claude Code drops a notifications/claude/channel notification without a word
// when the session did not load the server as a channel: it was started
// without --dangerously-load-development-channels server:<name> (or
// --channels plugin:<name>@<marketplace>), in print mode, through the Agent
// SDK, or with channels off by policy. The adapter is started from .mcp.json
// in every one of those cases, and a push that nobody sees is a message that
// was acked and lost. So push is opt-in: it is on only when the user said so
// (PEERBUS_PUSH) or when the Claude Code process above the adapter carries the
// channel flag for this server. Otherwise the adapter attaches nothing, acks
// nothing and serves bus_drain like the generic adapter does.

const (
	// EnvPush forces the push mode of the cc adapter: 1, true or on for
	// push, 0, false or off for none. Unset or empty means detect.
	EnvPush = "PEERBUS_PUSH"
	// EnvServerName is the name the user gave this server in .mcp.json, which
	// the channel flag names. Default DefaultServerName.
	EnvServerName = "PEERBUS_SERVER_NAME"
	// DefaultServerName is the name of the server in the documented .mcp.json.
	DefaultServerName = "peerbus"
)

// maxAncestors is how many processes above the adapter are looked at: the
// adapter may be started through a wrapper (an env or a secret launcher).
const maxAncestors = 5

// channelFlags are the options of Claude Code that load a server as a channel.
var channelFlags = []string{"--dangerously-load-development-channels", "--channels"}

// procReader reads one process: its parent and its argument vector. An error
// means the process cannot be read (it is gone, or not ours to read).
type procReader func(pid int) (ppid int, argv []string, err error)

// PushDecision is the push mode of a cc adapter and the reason for it, in a
// form fit for a log line: it never carries a command line.
type PushDecision struct {
	On     bool
	Reason string
}

// DecidePush decides, once, whether the cc adapter pushes. An explicit
// PEERBUS_PUSH always wins; otherwise the processes above this one are
// looked at. It fails only on a value of PEERBUS_PUSH or PEERBUS_SERVER_NAME
// that cannot be understood: a process that cannot be read means push is off.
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
	if forced {
		return PushDecision{On: on, Reason: EnvPush + "=" + strings.TrimSpace(getenv(EnvPush))}, nil
	}
	name := strings.TrimSpace(getenv(EnvServerName))
	if name == "" {
		name = DefaultServerName
	}
	if err := validateServerName(name); err != nil {
		return PushDecision{}, fmt.Errorf("%s: %w", EnvServerName, err)
	}
	if read == nil {
		return PushDecision{Reason: "detection is not available on this platform"}, nil
	}
	return detectPush(read, ppid, name), nil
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
	if strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r == 0x7f || r == ':' || r == '@' || r == ',' }) {
		return errors.New("must be the name of the server in .mcp.json: no whitespace, ':', '@' or ','")
	}
	return nil
}

// detectPush walks up from pid, at most maxAncestors processes, and looks for
// the Claude Code process: the first one whose command line carries a channel
// flag. Push is on when that flag names server and the run is interactive. Any
// error ends the walk with push off.
func detectPush(read procReader, pid int, server string) PushDecision {
	for range maxAncestors {
		if pid <= 0 {
			break
		}
		ppid, argv, err := read(pid)
		if err != nil {
			return PushDecision{Reason: fmt.Sprintf("no channel flag found (process %d could not be read)", pid)}
		}
		switch f := scanChannelFlags(argv, server); {
		case !f.present:
			pid = ppid
			continue
		case !f.names:
			return PushDecision{Reason: fmt.Sprintf("the channel flag on pid %d does not name the server %q", pid, server)}
		case f.nonInteractive:
			return PushDecision{Reason: fmt.Sprintf("channel flag found on pid %d, but it is a non-interactive run (-p/--print)", pid)}
		}
		return PushDecision{On: true, Reason: fmt.Sprintf("channel flag found on pid %d", pid)}
	}
	return PushDecision{Reason: "no channel flag found"}
}

// flagScan is what a command line says about channels.
type flagScan struct {
	present        bool // a channel flag, naming anything
	names          bool // an entry of it names the server
	nonInteractive bool // -p or --print is an argument of its own
}

// scanChannelFlags reads an argument vector for the channel flags in both of
// their forms, `--flag value [value...]` (entries run to the next argument
// that starts with a dash) and `--flag=value`.
func scanChannelFlags(argv []string, server string) flagScan {
	var s flagScan
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		if arg == "-p" || arg == "--print" {
			s.nonInteractive = true
			continue
		}
		for _, flag := range channelFlags {
			switch {
			case arg == flag:
				s.present = true
				for i+1 < len(argv) && !strings.HasPrefix(argv[i+1], "-") {
					i++
					s.names = s.names || namesServer(argv[i], server)
				}
			case strings.HasPrefix(arg, flag+"="):
				s.present = true
				s.names = s.names || namesServer(strings.TrimPrefix(arg, flag+"="), server)
			}
		}
	}
	return s
}

// namesServer reports whether one entry of the channel flag is server:<name>
// or plugin:<name>@<marketplace> for this server.
func namesServer(entry, server string) bool {
	if n, ok := strings.CutPrefix(entry, "server:"); ok {
		return n == server
	}
	if rest, ok := strings.CutPrefix(entry, "plugin:"); ok {
		n, market, found := strings.Cut(rest, "@")
		return found && market != "" && n == server
	}
	return false
}
