# Spike: Claude `claude/channel` handshake (DOCUMENTED)

> **Status: DOCUMENTED — from official Claude Code `channels-reference`.**
> No live capture was required. The full, exact `claude/channel` wire schema
> was obtained from official Claude Code documentation
> (`channels-reference.md`, Claude Code v2.1.80+) and is recorded verbatim in
> [`CHANNELS_SCHEMA.md`](../../CHANNELS_SCHEMA.md) at the repo root. That file
> is the authoritative source; this doc summarizes it for the cc adapter and
> records the (now-unnecessary) capture procedure for history.
>
> The earlier BLOCKED/PROVISIONAL status is rescinded. The generic-only
> reduced variant of the v1 plan
> ([`docs/plans/completed/20260518-peerbus.md`](../plans/completed/20260518-peerbus.md))
> is RESCINDED; its Task 11 and the cc rows of its Task 12 were back in scope
> (see the Task 1 `✅ RESOLVED` note in that plan). The adapter described below
> is the v2 one.

## (a) Authoritative schema (DOCUMENTED — see CHANNELS_SCHEMA.md)

Sourced from `https://code.claude.com/docs/en/channels-reference.md` (Claude
Code v2.1.80+). The full reference with field tables, delivery guarantees,
and the permission-relay protocol lives in
[`CHANNELS_SCHEMA.md`](../../CHANNELS_SCHEMA.md). Summary of what the cc
adapter implements:

### Capability declaration (initialize result, server → client)

The MCP server declares the channel capability under
`capabilities.experimental`:

```json
{
  "capabilities": {
    "experimental": { "claude/channel": {} },
    "tools": {}
  }
}
```

- Key `experimental["claude/channel"]` (exact string), value always `{}`.
- `tools: {}` is the standard MCP capability; it must be present because the
  cc adapter also exposes the `bus_*` reply tools (two-way channel).
- The presence of `experimental["claude/channel"]` is what registers the
  notification listener so Claude Code accepts `notifications/claude/channel`.
- peerbus deliberately does **not** declare
  `experimental["claude/channel/permission"]`: the optional permission relay
  is intentionally out of scope — escalation policy lives in the consuming
  agent's prompt, never in the bus.

### Push / wake notification (server → client)

A JSON-RPC **notification** (no `id`):

```json
{
  "jsonrpc": "2.0",
  "method": "notifications/claude/channel",
  "params": {
    "content": "<framed message: header, notice, prefixed and escaped body>",
    "meta": { "from": "...", "tier": "...", "kind": "...", "msg_id": "...", "msg_source": "peer-bus", "sig": "...", "ts": "...", "key_fp": "SHA256:...", "key_source": "github-signing" }
  }
}
```

- **Method**: `notifications/claude/channel` (exact string).
- **`params.content`**: required string — the event body. Claude receives it
  as the text content of an injected `<channel>` XML block, **unescaped**.
  The adapter builds it from the framed message (header line, notice line,
  every body line prefixed with `| `) and escapes `&`, `<` and `>` in the
  body, so a peer cannot close the tag.
- **`params.meta`**: optional `Record<string, string>` — each key/value
  becomes an XML attribute on the `<channel>` tag. **All values must be
  strings.** Keys must be valid identifiers (letters, digits, underscores
  only); keys with hyphens or special characters are silently dropped
  (CHANNELS_SCHEMA.md §3). The cc adapter therefore uses identifier-safe
  meta keys: `from`, `tier`, `kind`, `topic` (topic messages only), `msg_id`,
  `msg_source`, `sig` and `ts`, and `key_fp` and `key_source` for an SSH
  signature the receiver checked. Its own notices carry `kind` (`system`),
  `self` and `event`.
- `source` is an attribute Claude Code sets itself, from the MCP server's
  configured name (CHANNELS_SCHEMA.md §3), and it identifies the channel. The
  payload member `source` is a label the **sender** writes (the reference
  clients write `peer-bus`; any peer can write anything), so peerbus does not
  put it under the key `source`: it goes under `msg_source`. A consuming
  agent's prompt must not key a policy off `msg_source`. The fields a
  receiver can rely on are `from`, which the broker binds to the
  authenticated login, and `tier`.

### Reply path (two-way channel)

Standard MCP — there is **no** special channel notification for replies.
Claude calls ordinary MCP tools the server advertises via
`ListToolsRequestSchema` / `CallToolRequestSchema`. peerbus exposes the same
tool surface as the generic adapter, without `bus_drain`: `bus_send`,
`bus_broadcast`, `bus_publish`, `bus_subscribe`, `bus_unsubscribe`,
`bus_topics` and `bus_peers`. The tool call and its result are the complete reply protocol; no
turn/correlation id is echoed.

### Timing

Claude Code drops notifications that arrive before the client has sent
`notifications/initialized`. With push on, the adapter attaches its event
stream, and so pushes anything, only after it has seen that notification. A
message counts as consumed, and is acknowledged on the broker, only when the
write of its notification to stdout succeeded.

**What that does not cover.** A successful write says the notification reached
Claude Code's pipe, not that Claude Code showed it. A session that did not
load the server as a channel (no `--dangerously-load-development-channels`
flag, `claude -p`, the Agent SDK, channels disabled by policy) drops channel
notifications without an error (CHANNELS_SCHEMA.md §3), and nothing in the
handshake tells the server which kind of session it is in. So push is opt-in:
the adapter pushes only when `PEERBUS_PUSH` says so, or when it finds the
channel flag for its server on the nearest Claude Code process above it (README,
"Wire an adapter"). Without push it declares no `claude/channel` capability,
attaches nothing and serves `bus_drain`. What detection cannot cover is
described in the README under "Known limits". The 2026-11-27 re-check notes
are in `CHANNELS_SCHEMA.md` section 7.

## (b) Capture procedure (retained for history — NOT needed)

The schema is fully documented; no live capture is necessary. The original
procedure (build a tee MCP server, launch `claude
--dangerously-load-development-channels server:<tee>`, capture frames) is
preserved here only as historical context — it has been superseded by the
official documentation in `CHANNELS_SCHEMA.md`. The remaining manual step is
the **end-to-end behavioural** verification (does an idle session actually
wake and can Claude reach a second peer), which is the Post-Completion
manual checklist at `docs/manual-e2e-claude-channel.md` — that is a
behavioural smoke test, not a schema capture.

## (c) Malformed sample

A push frame missing the required `method` field, which is not a valid push
notification (kept for reference; the tests check the frames the server
really writes, in `internal/channel/channel_test.go`):

```json
{
  "jsonrpc": "2.0",
  "params": { "content": "x" }
}
```

## References

- [`CHANNELS_SCHEMA.md`](../../CHANNELS_SCHEMA.md) — authoritative wire schema
- Official channels reference: https://code.claude.com/docs/en/channels-reference.md
- Official channels overview: https://code.claude.com/docs/en/channels.md
