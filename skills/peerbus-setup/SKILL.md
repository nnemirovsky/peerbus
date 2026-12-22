---
name: peerbus-setup
description: "Use when peerbus needs installing, updating or configuring: the peerbus binary is missing or its version differs from the plugin, the peerbus MCP server failed to start, logging in to a broker (the GitHub or OIDC device flow, the OIDC browser login, or a token), binding a stable session, creating, publishing or pinning SSH signing keys, choosing or switching how messages arrive (channel push, drain, CLI follow, webhook, remote MCP), creating a webhook task, or installing peerbus for another agent such as Codex."
---

# peerbus setup

Run every command in full, through the launcher: `sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" ...`. Never run a bare `peerbus`. The sections follow the order of a first run. A server that failed to start stays failed until the steps up to login are done, then it needs one reconnect (section 5).

## 1. Install or update

The plugin never downloads anything itself. This script is the one download it offers; it checks the binary against `checksums.txt` of the same release before it installs:

```sh
sh "${CLAUDE_PLUGIN_ROOT}/scripts/install.sh"
```

It installs the binary of the plugin's version to `~/.local/bin`. On Windows the plugin needs `sh` on `PATH` (Git for Windows has one); download `peerbus_windows_<arch>.exe` and `checksums.txt` from the release of the plugin's version, compare the SHA-256 hash with the entry in `checksums.txt`, and rename the file to `peerbus.exe` in a directory on `PATH`. Without `sh`, use a hand-written server entry (`mcp-config claude`, section 10) instead of the plugin. For a development build, run `make build` in a checkout, set `PEERBUS_BIN` to the absolute path of its `bin/peerbus` in the environment Claude Code is launched from, and relaunch Claude Code; the launcher runs it with a note. `PEERBUS_BIN` names one binary and the launcher looks nowhere else.

Scope: a plugin installed for the user starts in every project and mints a visible session in each unbound one. `claude plugin install peerbus@peerbus --scope project` installs it for one project. When moving to the plugin from a hand-written `.mcp.json`, remove its `peerbus` entry: two servers would both run.

## 2. Log in

Ask the user for the broker address.

With a static token, the user runs this in their own terminal, pastes the token, presses Enter and then Ctrl-D (the command prints no prompt and reads to the end of its input), so the token never enters the chat:

```sh
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" login --url <url> --token-stdin
```

With GitHub, or an OIDC broker that has a device flow, start the device flow, show the user `verification_uri` and `user_code`, and finish once they approve:

```sh
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" login --url <url> --start --json
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" login --finish --wait 90s
```

Run the second command again on "not approved yet"; its wait stays under the Bash tool's two-minute limit. For GitHub Enterprise add `--github-api-url <api-url>` to both.

An OIDC broker whose issuer has no device endpoint answers `--start` that the broker has no device-flow login. Then the user runs the browser login in their own terminal (it waits for the browser, so it does not fit the agent's Bash tool), opens the address it prints in a browser and signs in at the issuer:

```sh
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" login --url <url> --browser
```

When the browser is on another computer, the user copies the address the browser ended on and pastes it into `login --paste` on this computer (the line below).

A token that the user has on one line (or an address that the broker's sign-in page showed, see section 9) goes in with `--paste`; the user runs it in their own terminal, so the token never enters the chat:

```sh
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" login --url <url> --paste
```

## 3. Session

Bind the project to a stable session; its messages, subscriptions and cursors then outlive restarts:

```sh
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" session use <name>
```

Without a binding the adapter mints a name per run and deletes the session at exit. What reached it after the last drain, its subscriptions and its cursors go with it, and a direct message sent to that name afterwards fails at the sender.

## 4. Signing (optional)

```sh
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" key init
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" key show
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" key pin <login> @<file>
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" key fetch <login>
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" key pins
```

`key show` prints the public key to publish as a GitHub signing key; receivers without GitHub run `key pin`. On an OIDC broker receivers always pin the key, because the broker names no key server, and the operator may also list it for the broker's own check (a key list in the broker's own settings). Setting `PEERBUS_ACCEPT=signed` changes the environment: relaunch Claude Code.

## 5. Reconnect, once

Open `/mcp` and reconnect `plugin:peerbus:peerbus`, or restart Claude Code. After a failure within the last 15 minutes new sessions skip the server until then. Every later change of login, binding or keys needs the same reconnect; a change of the launch environment needs a relaunch.

## 6. Modes

- Channel push: relaunch with `claude --dangerously-load-development-channels plugin:peerbus@peerbus` (interactive only; accept the dialog). Run `webhook clear` first when a webhook is set. An organization that allowlists `peerbus@peerbus` for `--channels` adds `PEERBUS_PUSH=1` on the launch; that variable then reaches every `claude -p` started inside.
- Drain: plain `claude`, the default. The agent reads its messages with `bus_drain`, a few at a time.
- CLI follow: `pull --follow [--json]` in a terminal or a background watcher.

## 7. Webhook

The secret has one source, a file the agent never prints. One Bash call makes it and prints only the path:

```sh
umask 077; d=$(mktemp -d); head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$d/secret"; echo "$d/secret"
```

Shell variables do not survive between Bash calls, so later calls name the printed path. The webhook belongs to a session: every `webhook` command carries `PEERBUS_SESSION=<session>`, the session part of `bus_peers`' `self` (or `session.name` of `status --json`). The default github format signs with the header `X-Peerbus-Signature: sha256=<hex>`:

```sh
PEERBUS_SESSION=<session> sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" webhook set <url> < <secret-path>
```

`--header NAME`, `--prefix TEXT` and `--encoding hex|base64` match a receiver that expects another github-style header. A Standard Webhooks receiver needs `--format standard` and a secret of the form `whsec_<base64>` (the broker refuses any other for that format), so make the file with this call instead and give the receiver that exact string:

```sh
umask 077; d=$(mktemp -d); printf 'whsec_%s' "$(head -c 32 /dev/urandom | base64)" > "$d/secret"; echo "$d/secret"
PEERBUS_SESSION=<session> sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" webhook set <url> --format standard < <secret-path>
```

The user copies the secret from the file into the receiver, in their own terminal or editor, and says so. Then one call removes the directory by its path, and:

```sh
PEERBUS_SESSION=<session> sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" webhook test
PEERBUS_SESSION=<session> sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" webhook show
PEERBUS_SESSION=<session> sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" webhook clear
```

`webhook clear` stops delivery. The broker must allow the destination.

## 8. A task-runner webhook

When the receiver is a scheduled task in the agent harness, make the hex secret file of section 7 first, without `webhook set`. Create the task with the harness's scheduling tool:

- signature: header `X-Peerbus-Signature`, prefix `sha256=`, encoding `hex`, with the secret the user copies from the file into the harness's secret request;
- filter: `body.type` equals `message`;
- dedupe replay key: `{{body.delivery_id}}`;
- prompt: carry the delivery into the run with `{{body.delivery_id}}`, `{{body.message.attestation.from}}` and `{{body.text}}` between markers, because the run sees only its prompt.

The task expects the default github format, so run `webhook set` with the session prefix, the task's URL and no `--format`, reading the secret from the same file, and remove the directory.

## 9. Remote MCP

When the user says the broker's operator turned on OAuth for the remote MCP (set the broker's public URL), or as the first try, use the OAuth way: the host signs in by itself and no token is pasted into its config.

```sh
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" mcp-config remote --session <name> --oauth
```

Put the printed config in the host, then the user signs in from the host: in Claude Code, `/mcp` and Authenticate, or `claude mcp login <server>` (`--no-browser` over SSH). The session stays a header; never put `?session=` in the address with OAuth. A browser on another machine pastes the address it ended on into Claude Code's prompt, or into `login --paste` on the host's machine (section 2). When the host reports that it cannot sign in, most likely the broker has OAuth off (a proxy that does not forward the broker's metadata, or a refused sign-in, fail the same way): use the token way, which is also the way for a headless host (`claude -p` cannot sign in):

```sh
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" mcp-config remote --session <name>
```

Put the printed config in the host and `PEERBUS_TOKEN` in the host's environment. No command prints the token: the user copies it, in their own terminal or editor, from the `token` field of `credentials.json` in the peerbus config directory (`PEERBUS_CONFIG_DIR`, else `peerbus` under the OS config directory, such as `~/.config/peerbus` on linux or `~/Library/Application Support/peerbus` on macOS), or uses the static token they logged in with. Push comes only through a webhook, alone or together with the remote MCP.

## 10. Other agents

```sh
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" mcp-config codex --session <name>
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" mcp-config stdio --session <name>
```

The first prints a block for `~/.codex/config.toml`; replace an existing `[mcp_servers.peerbus]` with it (its `env_vars` forwards the client settings). The second suits any MCP host. Put the rules block of `${CLAUDE_PLUGIN_ROOT}/docs/integrations/agents-snippet.md` into the agent's `AGENTS.md`.

## 11. Troubleshooting

- `peerbus plugin: the peerbus binary is not installed`, or a version differing from the plugin: run section 1.
- `peerbus plugin: note: ... is a development build`: only a note; the launcher runs that binary.
- `peerbus: adapter: ...` with exit 2 (no broker address, no token, a bad `PEERBUS_SSH_KEY` or `PEERBUS_ACCEPT`): fix that setting, then section 5.
- The server shows `failed` in `/mcp`: reconnect there; `claude --debug` logs the server's stderr.
- `mode` `broker-incompatible` in `status --json`: the broker and the binary speak different protocols; upgrade one of them.

```sh
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" status --json
```
