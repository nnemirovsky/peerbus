# The Claude Code plugin

The repository is also a Claude Code plugin marketplace. The plugin starts the
`cc` adapter as an MCP server (`plugin:peerbus:peerbus`) and ships two skills:
`peerbus` (send and receive) and `peerbus-setup` (install, log in, sessions,
keys, modes). It adds no code of its own: the server is `peerbus adapter
--adapter=cc`, started through a small launcher that checks the binary.

## Install and scope

```sh
claude plugin marketplace add nnemirovsky/peerbus
claude plugin install peerbus@peerbus
```

On Claude Code 2.1.275 or later, `/plugin install peerbus --marketplace
nnemirovsky/peerbus` does both in one step.

`claude plugin install` defaults to the **user scope**: the plugin's adapter
starts in every Claude Code session on the machine, in every project. A
session in a directory without a bound session mints one on the broker, and it
shows in other users' `peers` until it exits. While you are not logged in,
every session shows the server as failed. Install for one project with
`--scope project` (the shared `.claude/settings.json`) or `--scope local`.

A hand-written `peerbus` server in a project `.mcp.json` next to the plugin
starts a second `cc` adapter, on the same session when the directory is bound,
and two drains of one session compete. When you move to the plugin, remove that
entry. (`peerbus mcp-config claude` says so on stderr.) By the entry-kind rule
below at most one of the two pushes.

Then run `/peerbus:peerbus-setup`. It asks Claude to follow the first-run order
below.

## The launcher

`.claude-plugin/mcp.json` starts `sh ${CLAUDE_PLUGIN_ROOT}/scripts/peerbus
adapter --adapter=cc`. The launcher is POSIX `sh`; it needs nothing else. It
never downloads anything and writes nothing to stdout, which is the adapter's
MCP channel. It does this, in order:

1. Reads the plugin version from `.claude-plugin/plugin.json` and exports it
   as `PEERBUS_PLUGIN_VERSION` (an inherited value never counts).
2. Derives the plugin id `<plugin>@<marketplace>` and exports it as
   `PEERBUS_PLUGIN_ID`: from the cache path of an installed plugin
   (`.../plugins/cache/<marketplace>/<plugin>/<version>/`) or, for a plugin
   loaded with `--plugin-dir`, `peerbus@inline`. When it cannot tell, the
   variable is unset, which keeps push off.
3. Finds the binary: `PEERBUS_BIN` (when set it is the only candidate), then
   `$PEERBUS_INSTALL_DIR/peerbus`, `~/.local/bin/peerbus` and `peerbus` on
   `PATH`. `PEERBUS_BIN` and `PEERBUS_INSTALL_DIR` must be absolute paths: a
   relative one would name a file of whatever directory the launcher runs in,
   so it is refused. Under the `sh` of Git for Windows, MSYS2 or Cygwin
   (`uname -s` starts with `MINGW`, `MSYS` or `CYGWIN`) a drive-letter path
   (`C:\...`, `C:/...`) and a UNC path (`\\server\share\...`) are absolute
   too; on any other system they name a file of the current directory and are
   refused. The install directories come before `PATH`, so a stale binary on
   `PATH` never shadows the one the install script just put in place.
4. Runs `<binary> --version` with no stdin (the MCP stream stays for the
   adapter), which must print `peerbus <plugin version>`, and starts the
   adapter with `exec`.

| Situation | stderr line (starts with `peerbus plugin: `) | Exit |
| --- | --- | --- |
| no version line in `plugin.json` | `cannot tell the plugin version: ... has no version line` | 1 |
| `PEERBUS_BIN` or `PEERBUS_INSTALL_DIR` is not an absolute path | `PEERBUS_BIN=<path> is not an absolute path: set the absolute path of the binary or unset it, or run /peerbus:peerbus-setup` (`PEERBUS_INSTALL_DIR=<dir> ... of the directory ...` for the other) | 1 |
| `PEERBUS_BIN` is not an executable file | `PEERBUS_BIN=<path> is not an executable file: fix it or unset it, or run /peerbus:peerbus-setup` | 1 |
| no binary found | `the peerbus binary is not installed (looked in ~/.local/bin and PATH): run /peerbus:peerbus-setup to install <version>`; with `PEERBUS_INSTALL_DIR` set, `(looked in <that dir>, ~/.local/bin and PATH)` | 1 |
| `--version` fails or prints something else | `<path> does not report a peerbus version: run /peerbus:peerbus-setup to install <version>` | 1 |
| binary version equals the plugin version | nothing | the adapter's |
| binary is `0.0.0-dev` (`go install`, `make build`) | `note: <path> is a development build (0.0.0-dev); the plugin is <version>`, then it starts | the adapter's |
| any other version | `<path> is peerbus <other>, the plugin needs <version>: run /peerbus:peerbus-setup to install <version>` | 1 |

## Push under the plugin

peerbus is not on Anthropic's channel allowlist, so the documented way to get
push is the development flag, interactive only:

```sh
claude --dangerously-load-development-channels plugin:peerbus@peerbus
```

Claude Code asks you to confirm the flag in a dialog (Exit quits). The adapter
decides once, at start, whether to push (see
[Wire an adapter](../../README.md#3-wire-an-adapter) for the whole rule). Under
the plugin the entry has to be `plugin:<id>` **exactly**, the id being the
installed copy's `<plugin>@<marketplace>`:

| Launch | Push |
| --- | --- |
| `--dangerously-load-development-channels plugin:peerbus@peerbus` | on |
| the same with another marketplace (a typo, a fork, a second copy) | off: Claude Code registers that channel for another plugin |
| `--plugin-dir <checkout> --dangerously-load-development-channels plugin:peerbus@inline` | on |
| `--dangerously-load-development-channels server:peerbus` | off for the plugin's adapter (that entry names a `.mcp.json` server) |
| `--channels plugin:peerbus@peerbus` | off: it drains and acks nothing by itself. An organization that allowlists `peerbus@peerbus` adds `PEERBUS_PUSH=1` on the launch |
| `PEERBUS_PUSH=1 claude ...` | on, and inherited by every `claude -p` started inside, which then loses its pushes |
| plain `claude`, `claude -p`, the Agent SDK | off: `bus_drain` |

The launcher derives the id as above. With no id (Claude Code ran it from a
path that names no marketplace) the adapter drains, and its start log says
`PEERBUS_PLUGIN_ID is unset`. Set `PEERBUS_PUSH` on the launch, never in a
config file.

## Sessions

- **Stable session.** `peerbus session use NAME` in the project binds its git
  top level. The adapter resolves the binding at start and never deletes that
  session, so messages, subscriptions and cursors outlive restarts.
- **Minted fallback.** Without a binding the adapter mints a name per run and
  deletes the session when it exits. What reached it after the last drain (or
  was not yet pushed), its subscriptions and its cursors go with it, and a
  direct message sent to that name afterwards fails at the sender with
  `unknown_recipient`. If the delete is lost, the session stays up to its TTL.
- The usage skill takes the session part of `self` from `bus_peers` and passes
  it to every CLI command that uses one, so a `cd` in the Bash tool cannot
  point a command at another session: `peers` as
  `sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" peers --session <session>`, and
  `send`, `subscribe`, `unsubscribe` and `pull` with
  `PEERBUS_SESSION=<session>` in front. `status` is the exception: the skill
  runs the exact `status --json` from the project directory, which reads the
  binding `session use` made, and checks its `session.name` against `self`.
  When they differ (a minted session with no binding, or another directory),
  it runs `status --json --session <session>`, which asks for approval. Claude Code substitutes only the braced
  `${CLAUDE_PLUGIN_ROOT}` in a skill; the Bash tool's environment has no such
  variable.
- Every command run through the launcher counts as under the plugin, the
  skill's own `status` too, so `status` reports `cc-push` or `cc-drain`, never
  `follow` or `pull`. With no `bus_*` tools in the session the adapter is not
  running there, and the skill reads with a bounded
  `pull --json --limit 5` instead of `bus_drain`.
- A change of login, binding or keys takes effect at the adapter's next start:
  `/mcp`, Reconnect `plugin:peerbus:peerbus`, or restart Claude Code. A change
  of the environment Claude Code started with (`PEERBUS_PUSH`,
  `PEERBUS_SSH_KEY`, `PEERBUS_ACCEPT`) needs a relaunch.

## When the server cannot start

Two failures look the same to Claude Code: the launcher exits 1 with one
`peerbus plugin: ...` line (table above), or the adapter exits 2 with one
`peerbus: adapter: ...` line (no broker address, no token, a bad setting).
Claude Code then:

- shows `plugin:peerbus:peerbus` as `failed` in `/mcp` (Reconnect retries) and
  offers no `bus_*` tools; `claude -p` runs without them. `claude mcp list`
  prints `plugin:peerbus:peerbus: sh .../scripts/peerbus adapter --adapter=cc -
  ✘ Failed to connect — CONNECTION_CLOSED: Connection closed`;
- skips the server in new sessions for 15 minutes, in every project: such a
  session does not start the server at all and logs nothing about it. The
  skip is remembered per server name (`plugin:peerbus:peerbus`) together with
  a fingerprint of the server's command line, so a copy of the plugin at
  another path (another marketplace, `--plugin-dir`) is started again. `/mcp`
  Reconnect retries sooner; `claude mcp list` always starts the server, and a
  successful start there clears the skip;
- keeps the stderr line in the debug log (`claude --debug`, or
  `--debug-file FILE`), as `MCP server "plugin:peerbus:peerbus" Server stderr:
  peerbus plugin: ...`. Claude Code starts a server that closes before
  `initialize` a second time, so the line shows up twice.

So the order of a first run matters: no binary, then no login. The usage skill
does not depend on the tools: it runs `status --json` through the launcher,
which prints the launcher's line or `mode` `setup-needed`, and loads the setup
skill.

## First-run order

1. `claude plugin marketplace add ...`, `claude plugin install ...` (above).
2. `/peerbus:peerbus-setup`: install the binary (`scripts/install.sh`: the
   binary of the plugin's version, checked against `checksums.txt` of the same
   release, into `~/.local/bin`).
3. Log in (`login --url URL --token-stdin`, or the GitHub device flow with
   `--start` and `--finish`).
4. Bind a session (`session use NAME`).
5. Optional: signing keys (`key init`, `key pin`).
6. One `/mcp` Reconnect of `plugin:peerbus:peerbus`, or a restart. The server
   stays failed until step 3 is done.
7. Optional: a mode (push with the development flag, webhook, remote MCP,
   another agent).

## The skills

| Skill | When | `allowed-tools` |
| --- | --- | --- |
| `peerbus` | sending and receiving, a `[peerbus]` message or channel event arrives | only the launcher's read-only commands in one form each, with nothing in front of `sh`: the exact `status --json`, `peers --session *`, `topic list *`, `message get *`, `verify *`. No rule starts with a variable assignment: a glob such as `PEERBUS_SESSION=*` would also match more assignments, `PEERBUS_BIN` among them. A glob also matches every flag after it, so it is kept only on commands whose flags change no address, credential or state (`--json`, `--all`, `--session`); `status` takes `--url` and is approved only as the exact line. `status --json --session <session>`, sends, subscriptions and pulls prompt for approval |
| `peerbus-setup` | install, login, sessions, keys, modes, webhooks | none: every command prompts |

`allowed-tools` covers only the skill's own Bash calls. Loading the skill and
calling the `bus_*` tools follow the session's permission mode: in the
`default` mode both ask first, and a `claude -p` run refuses them unless a rule
allows them, such as `Skill(peerbus:peerbus)` and
`mcp__plugin_peerbus_peerbus__bus_peers`.

Known limit: a token in `PEERBUS_TOKEN` goes to any `--url` a command is
given. Only the stored token is kept to the broker that issued it. Keep
`PEERBUS_TOKEN` in the environment only where sending it to an address on a
command line is intended, and approve a prompted command with `--url` only
when you know the address.

Both skills run the launcher through `sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus"`
and never a bare `peerbus`, so a stale binary on `PATH` is not used and the
version check is not skipped. The rules block of the usage skill and
[`agents-snippet.md`](agents-snippet.md) are rendered from `internal/framing`;
never edit them by hand (`go generate ./...`).

## Updating

```sh
claude plugin marketplace update peerbus
claude plugin update peerbus@peerbus
```

then `/peerbus:peerbus-setup`: the new plugin version needs the matching
binary. Until it is installed the server fails with the launcher's line, and
new sessions skip it for 15 minutes.

## Local development

```sh
make build                       # writes bin/peerbus
claude --plugin-dir /path/to/checkout
```

A checkout has the version of its `plugin.json` and a `bin/peerbus` of
`0.0.0-dev`. Put `bin/peerbus` in use with `PEERBUS_BIN=/path/to/checkout/bin/peerbus`
(an absolute path) in the environment Claude Code is launched from; the
launcher runs it with the development note, which the usage skill takes as a
note and not as a failure. Claude Code also adds a plugin's
`bin/` directory to the Bash tool's `PATH`, so the gitignored `bin/` of the
checkout works as the plugin's `bin/` under `--plugin-dir`. For push, a plugin
loaded this way has the id `peerbus@inline`:

```sh
claude --plugin-dir /path/to/checkout \
  --dangerously-load-development-channels plugin:peerbus@inline
```

Changing `internal/framing` needs `go generate ./...` (or `make generate`);
`TestRenderedFilesAreCurrent` fails otherwise. Releases are described in
[CONTRIBUTING.md](../../CONTRIBUTING.md): the tag, `plugin.json` and the
marketplace `ref` are one version, checked when the tag is pushed.
