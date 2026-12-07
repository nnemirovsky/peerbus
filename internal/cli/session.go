package cli

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

// session implements `peerbus session use|show|list|rm`.
func (a *app) session(ctx context.Context, args []string) error {
	usage := usageOf("session")
	if len(args) == 0 {
		return usagef("usage: %s %s", programName, usage)
	}
	switch args[0] {
	case "use":
		return a.sessionUse(ctx, args[1:])
	case "show":
		return a.sessionShow(ctx, args[1:])
	case "list":
		return a.sessionList(ctx, args[1:])
	case "rm":
		return a.sessionRm(ctx, args[1:])
	}
	return usagef("unknown session command %q: usage: %s %s", args[0], programName, usage)
}

// gitTopLevel returns the git top level of dir, spelled like dir is. A
// directory outside a repository (or a machine without git) gives false.
func gitTopLevel(ctx context.Context, dir string) (string, bool) {
	out, err := exec.CommandContext(ctx, "git", "-C", dir, "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return "", false
	}
	top := filepath.Clean(filepath.FromSlash(strings.TrimSpace(string(out))))
	// git prints the real path; keep the spelling of dir (a symlinked
	// temp directory, for one) so that the binding matches the working
	// directory the shell reports.
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return top, true
	}
	realTop, err := filepath.EvalSymlinks(top)
	if err != nil {
		return top, true
	}
	rel, err := filepath.Rel(realTop, realDir)
	if err != nil {
		return top, true
	}
	up := dir
	if rel != "." {
		for range strings.Count(filepath.ToSlash(rel), "/") + 1 {
			up = filepath.Dir(up)
		}
	}
	return up, true
}

func (a *app) sessionUse(ctx context.Context, args []string) error {
	fs := a.flagSet("session use", "session use NAME [--dir DIR]")
	dir := fs.String("dir", "", "directory to bind (default: the working directory)")
	pos, err := parseMixed(fs, args, 1)
	if err != nil {
		return err
	}
	name := pos[0]
	if err := wire.ValidateSessionName(name); err != nil {
		return usagef("%v", err)
	}
	c, err := a.connect()
	if err != nil {
		return err
	}
	if _, err := c.client.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: name}); err != nil {
		return apiFail(err, "cannot ensure the session %s", name)
	}

	target := *dir
	if target == "" {
		target = a.env.Cwd
	}
	if target == "" {
		return usagef("no directory to bind: pass --dir DIR")
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(a.env.Cwd, target)
	}
	target = filepath.Clean(target)
	if top, ok := gitTopLevel(ctx, target); ok {
		target = top
	}
	// Under the lock: agents started together in several worktrees each
	// add their own binding, and none may write back a file it read before
	// another one's change.
	err = UpdateBindings(ctx, c.r.ConfigDir, func(b Bindings) (bool, error) {
		b[target] = name
		return true, nil
	})
	if err != nil {
		return updateFailure(err, "cannot save the directory binding")
	}
	_, err = fmt.Fprintf(a.stdout(), "session %s is ready; %s is bound to it\n", name, target)
	return err
}

func (a *app) sessionShow(ctx context.Context, args []string) error {
	fs := a.flagSet("session show", "session show")
	if err := parse(fs, args); err != nil {
		return err
	}
	c, err := a.connect()
	if err != nil {
		return err
	}
	peer, err := c.peer(ctx)
	if err != nil {
		return err
	}
	w := a.stdout()
	_, _ = fmt.Fprintf(w, "session: %s\npeer:    %s\nfrom:    %s\n", c.r.Session, peer, c.r.SessionFrom)
	if c.r.BoundDir != "" {
		_, _ = fmt.Fprintf(w, "bound:   %s\n", c.r.BoundDir)
	}
	return nil
}

// ownSessions returns the caller's sessions from the broker's list.
func (c *conn) ownSessions(ctx context.Context) ([]wire.PeerInfo, error) {
	login, err := c.login(ctx)
	if err != nil {
		return nil, err
	}
	list, err := c.client.SessionList(ctx, wire.SessionListRequest{})
	if err != nil {
		return nil, apiFail(err, "cannot list the sessions")
	}
	login = wire.NormalizeLogin(login)
	var own []wire.PeerInfo
	for _, p := range list.Sessions {
		if wire.LoginOf(p.Name) == login {
			own = append(own, p)
		}
	}
	return own, nil
}

func (a *app) sessionList(ctx context.Context, args []string) error {
	fs := a.flagSet("session list", "session list")
	if err := parse(fs, args); err != nil {
		return err
	}
	c, err := a.connect()
	if err != nil {
		return err
	}
	own, err := c.ownSessions(ctx)
	if err != nil {
		return err
	}
	login, err := c.login(ctx)
	if err != nil {
		return err
	}
	current := ""
	if c.r.Session != "" {
		current = wire.PeerName(login, c.r.Session)
	}
	for _, p := range own {
		mark := ""
		if p.Name == current {
			mark = "  (current)"
		}
		_, _ = fmt.Fprintf(a.stdout(), "%-40s %s%s\n", p.Name, peerState(p), mark)
	}
	return nil
}

// peerState words the state of a session for a human.
func peerState(p wire.PeerInfo) string {
	state := "idle"
	if p.Attached {
		state = "attached"
	}
	return fmt.Sprintf("%-8s last seen %s", state, p.LastSeenAt.UTC().Format(time.RFC3339))
}

func (a *app) sessionRm(ctx context.Context, args []string) error {
	fs := a.flagSet("session rm", "session rm NAME")
	pos, err := parseMixed(fs, args, 1)
	if err != nil {
		return err
	}
	name := pos[0]
	if err := wire.ValidateSessionName(name); err != nil {
		return usagef("%v", err)
	}
	c, err := a.connect()
	if err != nil {
		return err
	}
	if err := c.client.SessionDelete(ctx, wire.SessionRequest{Session: name}); err != nil {
		return apiFail(err, "cannot remove the session %s", name)
	}
	removed := 0
	err = UpdateBindings(ctx, c.r.ConfigDir, func(b Bindings) (bool, error) {
		removed = 0
		for dir, bound := range b {
			if bound == name {
				delete(b, dir)
				removed++
			}
		}
		return removed > 0, nil
	})
	if err != nil {
		return updateFailure(err, "cannot save the directory bindings")
	}
	_, err = fmt.Fprintf(a.stdout(), "removed session %s and %d directory binding(s)\n", name, removed)
	return err
}

// peers implements `peerbus peers`.
func (a *app) peers(ctx context.Context, args []string) error {
	fs := a.commandFlags("peers")
	all := fs.Bool("all", false, "list every session, not only the attached or recently seen ones")
	session := fs.String("session", "", "the session to mark as you (default: the resolved session)")
	if err := parse(fs, args); err != nil {
		return err
	}
	c, err := a.connectWith(Flags{Session: *session})
	if err != nil {
		return err
	}
	self, err := c.peer(ctx)
	if err != nil {
		return err
	}
	// Without --all the broker keeps the sessions that are in use: an
	// attached one is seen at every keep-alive of its stream.
	var req wire.SessionListRequest
	if !*all {
		req.ActiveWithinSeconds = int64(wire.ActivePeersWindow / time.Second)
	}
	list, err := c.client.SessionList(ctx, req)
	if err != nil {
		return apiFail(err, "cannot list the sessions")
	}
	for _, p := range list.Sessions {
		mark := ""
		if p.Name == self {
			mark = "  (you)"
		}
		_, _ = fmt.Fprintf(a.stdout(), "%-40s %s%s\n", p.Name, peerState(p), mark)
	}
	if len(list.Sessions) == 0 && !*all {
		_, _ = fmt.Fprintln(a.stderr(), "no active peers: pass --all to list every session")
	}
	return nil
}
