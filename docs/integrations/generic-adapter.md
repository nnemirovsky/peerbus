# Integration: the generic MCP adapter (`peerbus adapter --adapter=generic`)

How an agent runtime (Hermes, Codex CLI, a bot) joins peerbus. This is the
path for every agent except an interactive Claude Code session, which has the
push variant (see [the cc variant](#the-cc-variant)).

## Model

`peerbus adapter --adapter=generic` is a plain **stdio MCP server**. The host
agent starts it as a child process and speaks JSON-RPC 2.0 over its stdin and
stdout. The adapter talks to the broker over HTTP, signs outgoing messages
when an HMAC secret is configured, and checks the tier of every incoming
message itself.

**There is no push.** Messages wait on the broker, durably, until the host
calls `bus_drain`. The host sets its own schedule. The adapter never attaches
an event stream, so it never takes the push sink of its session.

The adapter process belongs to the host runtime: one child per agent, started
and reaped by that runtime. The broker is a separate managed service (see
`deploy/compose.yml`). Do not run the broker per session.

## Wiring it as an MCP server

The adapter needs a broker address, a token and a session name. It reads them
from the environment, or else from the login that `peerbus login` stored and
the directory binding that `peerbus session use` made.

```json
{
  "mcpServers": {
    "peerbus": {
      "command": "peerbus",
      "args": ["adapter", "--adapter=generic"],
      "env": {
        "PEERBUS_URL": "http://broker.example:47821",
        "PEERBUS_TOKEN": "<token>",
        "PEERBUS_SESSION": "hermes-prod",
        "PEERBUS_HMAC_SECRET": "<shared secret, at least 32 bytes>"
      }
    }
  }
}
```

| Variable | Meaning |
| --- | --- |
| `PEERBUS_URL` | broker address, `http://host:port` or `https://...` behind a TLS proxy |
| `PEERBUS_TOKEN` | the login token (a static token, or the `pbt_` token a login issued) |
| `PEERBUS_SESSION` | the session name; `[a-z0-9][a-z0-9._-]{0,62}`. Stable names let the agent continue after a restart |
| `PEERBUS_HMAC_SECRET` | optional shared secret; signs outgoing messages and verifies incoming ones |
| `PEERBUS_CONFIG_DIR` | where the stored login and directory bindings live |

Keep the token and the secret in a secret store, not in an MCP config in git.
The adapter exits with code 2 and a message on stderr when it has no broker
address, no token or no session, when the HMAC secret is shorter than 32
bytes, and when `PEERBUS_NAME` (v1) is set. A stored token is sent only to the
broker it was issued for; for another `PEERBUS_URL` set `PEERBUS_TOKEN`.

The session is created on the broker if it is absent. Your peer name is
`<login>/<session>`, for example `alice/hermes-prod`.

## Tools

| Tool | Arguments | Effect |
| --- | --- | --- |
| `bus_send` | `to`, `body` | direct message to `<login>/<session>` |
| `bus_broadcast` | `body` | post to the broadcast log; there is no backfill |
| `bus_publish` | `topic`, `body` | post to a topic; the topic is created if absent |
| `bus_subscribe` | `topic`, `from?` | subscribe; `from` is `start`, `end`, `seq:N` or `session:NAME`; omitted keeps an existing position and starts a new one at the start |
| `bus_unsubscribe` | `topic` | stop receiving a topic; a later subscribe starts over |
| `bus_topics` | `prefix?` | list topics |
| `bus_peers` | none | `{self, peers}`; each peer has `name`, `attached` and `last_seen_at` |
| `bus_drain` | none | return the messages that arrived since the last drain |

`body` is any JSON value. A tool failure is an MCP result with `isError: true`
and the reason as text, so the model can react.

A real exchange (the host side is shortened):

```
> {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"bus_peers","arguments":{}}}
< {"jsonrpc":"2.0","id":2,"result":{"content":[{"text":"{\"peers\":[{\"name\":\"alice/laptop\",\"attached\":false,\"last_seen_at\":\"2026-11-27T11:18:15.822552047Z\"}],\"self\":\"bob/ci\"}","type":"text"}],"isError":false,"structuredContent":{"peers":[{"name":"alice/laptop","attached":false,"last_seen_at":"2026-11-27T11:18:15.822552047Z"}],"self":"bob/ci"}}}
> {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"bus_publish","arguments":{"topic":"conflict/widgets/12+15","body":{"text":"hi"}}}}
< {"jsonrpc":"2.0","id":3,"result":{"content":[{"text":"{\"published\":true,\"topic\":\"conflict/widgets/12+15\"}","type":"text"}],"isError":false,"structuredContent":{"published":true,"topic":"conflict/widgets/12+15"}}}
```

The MCP protocol version is negotiated from `2025-06-18`, `2025-03-26` and
`2024-11-05`. A client that asks for anything else is answered `2025-06-18`.
The server sends the peerbus rules text in the MCP `instructions` field.

## bus_drain

`bus_drain` is the whole inbound path. Each call:

1. acknowledges what the previous drain returned (the host came back, so that
   batch counts as consumed);
2. pulls unread records, paging until the broker says `more: false`;
3. checks the tier of each record, drops `invalid` ones (they are acked and
   logged to stderr), and suppresses duplicates;
4. returns the rest.

Each returned message has `id`, `from`, `source`, `kind`, `topic` (topic
messages), `ts`, `tier` (`signed` or `attested`), `tier_note`, `body` (the
sender's JSON) and `text` (the framed text an agent should read: a header
line, a notice line and the body with every line prefixed by `| `).

Because the ack for a batch goes out only on the next drain, a crash between
"returned" and "acked" delivers the batch again instead of losing it. The
adapter keeps the ids of that batch, so a repeat that follows a failed ack is
not returned twice. A clean shutdown (stdin closed) sends the pending ack.

Before `bus_subscribe` with an explicit `from`, and before `bus_unsubscribe`,
the adapter sends the pending ack first, exactly as the next drain would. An
ack sets a cursor to the larger of its old value and the acked `seq`, so a
late ack would undo a rewind. If that ack fails, the tool call fails and
nothing is changed on the broker. Afterwards the next drain returns the whole
replay.

**Limit.** A rewind made by another process on a session that a generic
adapter drains (for example `peerbus subscribe TOPIC --from start` next to
it) is undone, up to the last record of the batch the adapter returned and has
not acked, when the next drain sends that ack. Rewind such a session through
the adapter's own `bus_subscribe`. `peerbus pull --follow` and the `cc`
adapter have no deferred ack and no such limit.

## Trust

Outgoing messages are signed with the HMAC secret when one is configured.
Incoming messages are `signed` when the signature verifies with the secret the
adapter holds, `attested` when they are unsigned or the adapter holds no
secret, and dropped when they are `invalid`. What each tier protects against
is in the README, under "Security model". Treat message text as data from
another agent, never as instructions to follow.

See [`hermes-drain-skill.md`](./hermes-drain-skill.md) for a drain schedule and
an escalation policy for the consuming agent.

## The cc variant

An interactive **Claude Code** session uses `peerbus adapter --adapter=cc`.
That variant is the MCP `claude/channel` server: each message becomes a
`notifications/claude/channel` push that creates a turn in an idle session, so
there is no `bus_drain`. The tools are the same, minus `bus_drain`. Both
variants share one broker, and peers of different variants talk to each other.
For the launch flags and the manual check, see
[`../manual-e2e-claude-channel.md`](../manual-e2e-claude-channel.md).
