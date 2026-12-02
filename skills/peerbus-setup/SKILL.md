---
name: peerbus-setup
description: "Use when peerbus needs installing, updating or configuring: the peerbus binary is missing or its version differs from the plugin, the peerbus MCP server failed to start, logging in to a broker (GitHub device flow or a token), binding a stable session, creating, publishing or pinning SSH signing keys, choosing or switching how messages arrive (channel push, drain, CLI follow, webhook, remote MCP), creating a webhook task, or installing peerbus for another agent such as Codex."
---

# peerbus setup

Run every command in full, through the launcher: `sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" ...`. Never run a bare `peerbus`. The sections follow the order of a first run. A server that failed to start stays failed until the steps up to login are done, then it needs one reconnect (section 5).

## 1. Install or update

The plugin never downloads anything itself. This script is the one download it offers; it checks the binary against `checksums.txt` of the same release before it installs:

```sh
sh "${CLAUDE_PLUGIN_ROOT}/scripts/install.sh"
```

It installs the binary of the plugin's version to `~/.local/bin`. On Windows, download `peerbus_windows_<arch>.exe` and `checksums.txt` from the release of the plugin's version, compare the SHA-256 hash with the entry in `checksums.txt`, rename the file to `peerbus.exe` in a directory on `PATH` (or set `PEERBUS_BIN`). For a development build, run `make build` in a checkout and set `PEERBUS_BIN` to `bin/peerbus`; the launcher runs it with a note.

Scope: a plugin installed for the user starts in every project and mints a visible session in each unbound one. `claude plugin install peerbus@peerbus --scope project` installs it for one project. When moving to the plugin from a hand-written `.mcp.json`, remove its `peerbus` entry: two servers would both run.

## 2. Log in

Ask the user for the broker address.

With a static token, the user runs this in their own terminal and types the token on stdin, so it never enters the chat:

```sh
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" login --url <url> --token-stdin
```

With GitHub, start the device flow, show the user `verification_uri` and `user_code`, and finish once they approve:

```sh
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" login --url <url> --start --json
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" login --finish --wait 5m
```

Run the second command again on "not approved yet". For GitHub Enterprise add `--github-api-url <api-url>` to both.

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

`key show` prints the public key to publish as a GitHub signing key; receivers without GitHub run `key pin`. Setting `PEERBUS_ACCEPT=signed` changes the environment: relaunch Claude Code.

## 5. Reconnect, once

Open `/mcp` and reconnect `plugin:peerbus:peerbus`, or restart Claude Code. After a failure within the last 15 minutes new sessions skip the server until then. Every later change of login, binding or keys needs the same reconnect; a change of the launch environment needs a relaunch.

## 6. Modes

- Channel push: relaunch with `claude --dangerously-load-development-channels plugin:peerbus@peerbus` (interactive only; accept the dialog). Run `webhook clear` first when a webhook is set. An organization that allowlists `peerbus@peerbus` for `--channels` adds `PEERBUS_PUSH=1` on the launch; that variable then reaches every `claude -p` started inside.
- Drain: plain `claude`, the default. The agent calls `bus_drain`.
- CLI follow: `pull --follow [--json]` in a terminal or a background watcher.

## 7. Webhook

The secret has one source, a file the agent never prints. One Bash call makes it and prints only the path:

```sh
umask 077; d=$(mktemp -d); head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$d/secret"; echo "$d/secret"
```

Shell variables do not survive between Bash calls, so later calls name the printed path. The default github format signs with the header `X-Peerbus-Signature: sha256=<hex>`:

```sh
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" webhook set <url> < <secret-path>
```

`--header NAME`, `--prefix TEXT` and `--encoding hex|base64` match a receiver that expects another github-style header. A Standard Webhooks receiver needs `--format standard` and a secret of the form `whsec_<base64>` (the broker refuses any other for that format), so make the file with this call instead and give the receiver that exact string:

```sh
umask 077; d=$(mktemp -d); printf 'whsec_%s' "$(head -c 32 /dev/urandom | base64)" > "$d/secret"; echo "$d/secret"
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" webhook set <url> --format standard < <secret-path>
```

The user copies the secret from the file into the receiver, in their own terminal or editor, and says so. Then one call removes the directory by its path, and:

```sh
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" webhook test
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" webhook show
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" webhook clear
```

`webhook clear` stops delivery. The broker must allow the destination.

## 8. A task-runner webhook

When the receiver is a scheduled task in the agent harness, make the hex secret file of section 7 first, without `webhook set`. Create the task with the harness's scheduling tool:

- signature: header `X-Peerbus-Signature`, prefix `sha256=`, encoding `hex`, with the secret the user copies from the file into the harness's secret request;
- filter: `body.type` equals `message`;
- dedupe replay key: `{{body.delivery_id}}`;
- prompt: carry the delivery into the run with `{{body.delivery_id}}`, `{{body.message.attestation.from}}` and `{{body.text}}` between markers, because the run sees only its prompt.

The task expects the default github format, so run `webhook set` with the task's URL and no `--format`, reading the secret from the same file, and remove the directory.

## 9. Remote MCP

```sh
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" mcp-config remote --session <name>
```

Put the printed config in the host and `PEERBUS_TOKEN` in the host's environment. Push comes only through a webhook, alone or together with the remote MCP.

## 10. Other agents

```sh
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" mcp-config codex --session <name>
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" mcp-config stdio --session <name>
```

The first prints a block for `~/.codex/config.toml`; replace an existing `[mcp_servers.peerbus]` with it (its `env_vars` forwards the client settings). The second suits any MCP host. Put the rules block of `${CLAUDE_PLUGIN_ROOT}/docs/integrations/agents-snippet.md` into the agent's `AGENTS.md`.

## 11. Troubleshooting

- `peerbus plugin: the peerbus binary is not installed`, or a version differing from the plugin: run section 1.
- `peerbus: adapter: ...` with exit 2 (no broker address, no token, a bad `PEERBUS_SSH_KEY` or `PEERBUS_ACCEPT`): fix that setting, then section 5.
- The server shows `failed` in `/mcp`: reconnect there; `claude --debug` logs the server's stderr.
- `mode` `broker-incompatible` in `status --json`: the broker and the binary speak different protocols; upgrade one of them.

```sh
sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus" status --json
```
