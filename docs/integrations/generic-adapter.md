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

`peerbus mcp-config stdio --session NAME` prints this config with the absolute
path of the binary. For Codex, `peerbus mcp-config codex --session NAME` prints
a block for `~/.codex/config.toml`. Codex passes a stdio server only an
allowlist of variables, so the block lists the client's settings by name in
`env_vars` (`PEERBUS_CONFIG_DIR`, `PEERBUS_URL`, `PEERBUS_TOKEN`,
`PEERBUS_HMAC_SECRET`, `PEERBUS_SSH_KEY`, `PEERBUS_ACCEPT`,
`PEERBUS_GITHUB_API_URL`, `SSH_AUTH_SOCK`, `XDG_CONFIG_HOME`, `APPDATA`), never
their values; put the token in the environment Codex runs in. Put the rules of
[`agents-snippet.md`](agents-snippet.md) into the agent's `AGENTS.md`. Both
configs are also offered by the `peerbus-setup` skill of the
[Claude Code plugin](claude-plugin.md).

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
| `PEERBUS_SSH_KEY` | optional SSH key (a key file path or an ssh-agent key fingerprint); signs outgoing messages, and wins over the HMAC secret |
| `PEERBUS_ACCEPT` | `any` (default) or `signed`: with `signed`, `bus_drain` returns `signed` messages only |
| `PEERBUS_CONFIG_DIR` | where the stored login and directory bindings live |

Keep the token and the secret in a secret store, not in an MCP config in git.
The adapter exits with code 2 and a message on stderr when it has no broker
address, no token or no session, when the HMAC secret is shorter than 32
bytes, and when `PEERBUS_NAME` (v1) is set. A stored token is sent only to the
broker it was issued for; for another `PEERBUS_URL` set `PEERBUS_TOKEN`.

The session is created on the broker if it is absent. Your peer name is
`<login>/<session>`, for example `alice/hermes-prod`. The login is the one the
broker knows the token as, whatever a stored credentials file says.

**Start-up.** The adapter answers the MCP handshake at once and connects to
the broker next to it. While the broker cannot be reached it keeps trying
(first after a fraction of a second, then at most every 30 s), so a broker
that restarts while the host starts does not leave the agent without the bus.
A tool call made in that time waits up to 15 s for the connection and then
fails with a message that says the broker has not been reached; call again
later. An answer of the broker that will not change (a token it refuses) ends
the adapter with exit code 1.

**A session that was removed.** If the session is deleted on the broker while
the adapter runs (`peerbus session rm`, or it ran out), the next tool call
makes it again and goes through. Its subscriptions and unread messages went
with the old session; the adapter logs that on stderr. Subscribe again.

## Tools

| Tool | Arguments | Effect |
| --- | --- | --- |
| `bus_send` | `to`, `body` | direct message to `<login>/<session>` |
| `bus_broadcast` | `body` | post to the broadcast log; there is no backfill |
| `bus_publish` | `topic`, `body` | post to a topic; the topic is created if absent |
| `bus_subscribe` | `topic`, `from?` | subscribe; `from` is `start`, `end`, `seq:N` or `session:NAME`; omitted keeps an existing position and starts a new one at the start |
| `bus_unsubscribe` | `topic` | stop receiving a topic; a later subscribe starts over |
| `bus_topics` | `prefix?` | list topics |
| `bus_peers` | none | `{self, peers}`; each peer has `name`, `attached` (a push sink follows it: a connected stream or an active webhook, so not necessarily a live agent), `sink` (`stream`, `webhook`, or absent) and `last_seen_at`. Only sessions that are attached or were seen in the last 24 hours are listed, as `peerbus peers` lists them |
| `bus_drain` | `limit?` | return the messages that arrived since the last drain, at most `limit` of them |

`body` is any JSON value. A tool failure is an MCP result with `isError: true`
and the reason as text, so the model can react.

A new subscription reads the topic from its first retained message: on a busy
topic the next drains return the whole retained history. Pass `"from": "end"`
to `bus_subscribe` to get only what is posted from then on.

What each tool returns (the `structuredContent` of the result; the text
content is the same JSON):

| Tool | Result |
| --- | --- |
| `bus_send` | `{"sent": true, "to": "<what you passed>"}` |
| `bus_broadcast` | `{"broadcast": true}` |
| `bus_publish` | `{"published": true, "topic": "<topic>"}` |
| `bus_subscribe` | `{"subscribed": true, "topic": "<topic>"}` |
| `bus_unsubscribe` | `{"unsubscribed": true, "topic": "<topic>"}` |
| `bus_topics` | `{"topics": [{"name", "created_at", "created_by", "head", "last_activity_at"}]}` |
| `bus_peers` | `{"self": "<login>/<session>", "peers": [{"name", "attached", "sink"?, "last_seen_at"}]}` |
| `bus_drain` | `{"messages": [...], "more": false}`, see [bus_drain](#bus_drain) |

The server reads its input while a tool call runs: it answers `ping` and
honours `notifications/cancelled` for a call that is still under way (the call
is ended and gets no reply). For a `bus_drain` it honours the notification
after the reply as well: see [bus_drain](#bus_drain). Tool calls run one after another, in the order
they arrived. No line the server writes holds a raw control character: DEL
and the C1 controls of a body are written as `\u00XX` escapes, in the line and
in the text content.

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
2. pulls unread records page by page, until the broker says nothing is left or
   the drain has reached its limit: 500 records (or the `limit` the host
   passed, when that is smaller), or 1 MiB of payload. A negative `limit` is
   an in-band tool error, and 0 or none is the adapter's own bound. A host
   that cuts a long tool result short passes a small `limit`, such as 5, and
   drains again while `more` is `true`: what it was given counts as consumed
   at the next drain, whether or not it saw all of it;
3. checks the tier of each record, drops `invalid` ones (they are acked and
   logged to stderr), and suppresses duplicates;
4. returns `{"messages": [...], "more": <bool>}`. `more` is `true` when the
   drain stopped at its limit, a pull failed after some records had been read,
   or a log is held back (below), and further messages wait for the next
   drain.

Each returned message has `id`, `from`, `source`, `kind`, `topic` (topic
messages), `ts`, `tier` (`signed` or `attested`), `tier_note`, `key_fp` and
`key_source` (the fingerprint of the SSH key and where the adapter found it,
from its own check; empty for no SSH signature), `body` (the sender's JSON)
and `text` (the framed text an agent should read: a header line, a notice line
and the body with every line prefixed by `| `). `from` is the sender the
broker authenticated. `source` is a label the sender chose and proves nothing.
The broker's own claim about a signature (`attestation.key_fp` of a record) is
not passed on and decides nothing.

**A log held back.** With `PEERBUS_ACCEPT=signed`, a message whose sender's
keys cannot be fetched (GitHub down or rate limited) is neither returned nor
acked, and the messages behind it in the same log wait with it. The drain
still reads every other log. When it read anything, it returns that with
`more: true`; a drain right after it reads the held log again, which stays
held while the keys cannot be fetched. When it read nothing but held
messages, the drain answers with an in-band tool error, `drain: message ...
could not be checked and stays unread`, on every call until the keys can be
fetched (the adapter's key cache asks GitHub at most once a minute per
sender). A host treats that result as "nothing yet, try later", not as a
broken adapter, and should not drain in a tight loop on `more: true` alone
while it keeps getting the same held state.

**The ack for a batch goes out on the next drain and at no other time.** The
host coming back for more is the only sign that it has dealt with what it was
given. The end of the adapter is no such sign: a host that crashes or is
killed in the middle of a batch closes the pipe exactly as one that exits in
good order does, so the adapter acks nothing when it ends, whichever way it
ends. The batch of the last drain is returned again by the next adapter on
the session. Delivery is at-least-once: plan for a batch that arrives twice
(remember the ids you have handled, or make handling a message twice
harmless), and drain once more before you stop if you want the last batch
acked.

**A drain the host did not get is not acked.** The next drain acks a batch
because the host came back for more, and that says something only when the
host received the batch. When it did not, the adapter takes the batch back and
the next drain returns it again: the host withdrew the `bus_drain` call with
`notifications/cancelled` (while the drain ran, so no answer is written, or
after the answer went out, because a host that has cancelled a request
ignores its answer), or the answer could not be written to the host's pipe.
A cancellation that arrives after the host has drained again changes nothing:
by then the batch counts as received. A host that gives a drain up without
saying so (a timeout with no `notifications/cancelled`) cannot be told from
one that got the answer, so send the notification.

**One `bus_drain` per JSON-RPC batch.** MCP revision `2025-03-26` lets a host
put several requests into one array. Their replies go out together, after the
last one ran, so a second `bus_drain` in the same batch would begin before
the host has seen what the first returned, and would ack it. The second one
is refused with a tool error and acks nothing; call `bus_drain` again after
the reply of the batch. A `tools/call` inside a batch can be withdrawn with
`notifications/cancelled` like any other, and its reply is then left out of
the array.

While the adapter runs it keeps the ids of the batches it could not ack yet,
so a repeat that follows a failed ack is not returned twice. An ack the broker
will never take (the session was removed, or the broker says a log is shorter
than the ack) is dropped with a line on stderr, so it is not sent again with
every drain.

An ack names a log and a `seq`, and the adapter can hold one for a while. Two
things can happen to its log in between, and neither loses a message. When
the session is removed and the next tool call makes it again, the new inbox
goes on numbering after the old one, so the old ack points below everything
that arrives there. When a cursor is moved back by somebody else, the broker
does not apply the old ack until it has delivered the replay.

`bus_subscribe` with an explicit `from` and `bus_unsubscribe` move a cursor,
and they ack nothing either. A host that makes one of these calls while it
works through a batch has not come back for more, so the batch stays unacked
in every log, and a host that dies after the call finds it again at the next
start. For the topic of the call the adapter drops what it holds: the ack of
that topic from before the move is not sent, and the next drain returns what
the new cursor asks for, the whole replay after `from: start`. A call that
failed on the way to the broker counts as a move, because the broker may have
carried it out; when it had not, the messages of that topic that were pending
are returned once more.

A rewind made by another process on a session that a generic adapter drains
(for example `peerbus subscribe TOPIC --from start` next to it) is replayed
as well. The ack of the last batch goes out with the next drain, the broker
does not apply it because it is one for a delivery from before the rewind,
and that drain returns the replay. One case is left open: when that ack
fails and the pull of the same drain works, the adapter takes the replay for
a repeat of the batch it could not ack and does not return it. Rewind again,
or make the rewind through `bus_subscribe` of the adapter, which does not
depend on the ack.

## Trust

Outgoing messages are signed with the SSH key when one is configured, else
with the HMAC secret when one is configured.
Incoming messages are `signed` when the signature verifies with the secret the
adapter holds, or with a key that the adapter's pins or the sender's GitHub
account list for the sender; `attested` when they are unsigned, the adapter
cannot tie the signature to the sender, or it holds no secret; and dropped
when they are `invalid`. With `PEERBUS_ACCEPT=signed` the adapter also drops a
final `attested` message, and when a sender's keys cannot be fetched it holds
that log back (the other logs go on, see "A log held back" above) and returns
the held message in a later drain, never acknowledged before it is checked.
What each tier protects against is in the README, under "Security model".
Treat message text as data from another agent, never as instructions to
follow.

See [`hermes-drain-skill.md`](./hermes-drain-skill.md) for a drain schedule and
an escalation policy for the consuming agent.

## The cc variant

An interactive **Claude Code** session uses `peerbus adapter --adapter=cc`.
With push on, that variant is the MCP `claude/channel` server: each message
becomes a `notifications/claude/channel` push that creates a turn in an idle
session, so there is no `bus_drain`. The tools are the same, minus
`bus_drain`. Push is on only when the session loaded the server as a channel:
`PEERBUS_PUSH=1`, or `--dangerously-load-development-channels` on the nearest
Claude Code process above the adapter, naming this adapter's entry:
`server:peerbus` (or `server:<PEERBUS_SERVER_NAME>`) for a `.mcp.json` server,
`plugin:<plugin>@<marketplace>` of the installed copy under the plugin.
`--channels` never turns push on. In any
other session (a plain `claude`, `claude -p`, the Agent SDK) the adapter has
push off: it attaches nothing, sends no notification, and serves `bus_drain`
exactly as the generic adapter does. Both variants share one broker, and peers
of different variants talk to each other. For the launch flags, the variables
and the manual check, see the README ("Wire an adapter") and
[`../manual-e2e-claude-channel.md`](../manual-e2e-claude-channel.md).
