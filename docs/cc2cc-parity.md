# cc2cc → peerbus parity matrix

This is the validation matrix proving peerbus does not regress any of the
[`non4me/cc2cc`](https://github.com/non4me/cc2cc) launch and ergonomics
behaviors called out in the plan's discovery context. Each row states the cc2cc
behavior, the peerbus v2 mechanism that subsumes it, and the tests in
`internal/integration` that prove it.

The suite drives a real broker (`internal/brokertest`, a SQLite file) through
the client surfaces behind one `Driver` interface: the raw API client, the
CLI, the `cc` adapter, the `generic` adapter, the remote MCP of the broker (in
its classic and its stateless shape) and a webhook receiver that verifies each
delivery with its own code.
`TestParityMatrix` sends every kind of message (topic, direct, broadcast),
unsigned, HMAC-signed and SSH-signed, from each of the five surfaces that send
to each of the seven that receive (35 ordered pairs; the remote MCP sends
unsigned only, as it holds no key) and checks sender, kind, topic, body and
framing, and that the message shows exactly once: the tier where the receiver
computes one, and the broker's check (`none`, `unverified`, `verified`, with
the key fingerprint) on the webhook and the remote MCP, where the broker is
the receiver.

| # | Parity row | cc2cc behavior | peerbus v2 mechanism | Proving test(s) |
|---|------------|----------------|----------------------|-----------------|
| 1 | Auto-register / unique name | each Claude session auto-claims a unique peer name on launch | the cc adapter mints `<adjective>-<noun>-<3 base36>` and creates the session with `create_only`, rotating on `session_exists` (a name whose create went unanswered is tried again and recognised as its own); a session is `<login>/<name>`, so logins never collide; a second adapter on the same session takes over its stream and the first is told (`replaced`); a minted session is removed when its adapter ends | `TestParity_AutoRegisterUniqueName`, `TestParity_SessionTakeover` |
| 2 | Peer discovery | a session can list the other live peers | `session/list`, exposed as the `bus_peers` MCP tool, with `attached` per peer; the tool lists the sessions that are attached or were seen in the last 24 hours | `TestParity_PeerDiscovery` |
| 3 | Direct message | session A messages session B by name | `send` with kind `direct` into the inbox log of `<login>/<session>`; durable, signed end to end when a secret is set | `TestParityMatrix` (`direct`, every pair) |
| 4 | Broadcast | a session fans a message out to all other sessions | one append to the broadcast log that every session reads; the sender is excluded, a session that joins later gets no backfill | `TestParity_BroadcastFanOutSenderExcluded`, `TestParityMatrix` (`broadcast`), `TestScenarioBroadcast` |
| 5 | HMAC signing / trust | messages are HMAC-SHA256 signed; recipients reject forged ones | HMAC over the exact payload bytes; the receiver classifies the tier itself (`signed`, `attested`, `invalid`); `invalid` is dropped before any surface | `TestScenarioSignedAndAttested`, `TestScenarioForgedSignatureDropped`, `TestScenarioForgedFromRejected` |
| 6 | Offline persistence + delivery on next session | a message to an offline peer is delivered when it next comes online | messages are durable in the inbox log; the next pull or stream attach reads them | `TestScenarioOfflineDirectDelivered`, `TestScenarioBrokerRestart` |
| 7 | Push-wake (cc) | an inbound message wakes an idle Claude session and creates a turn | the cc adapter is the `claude/channel` server; each surfaced message is exactly one `notifications/claude/channel` with the framed content and identifier-safe meta; push is on only by `PEERBUS_PUSH` or a detected channel flag (a session that did not load the channel gets `bus_drain` instead and loses nothing); nothing is pushed or acked before the host has sent `notifications/initialized`, and a body cannot close the `<channel>` tag | `TestParity_PushWakeNotification`, `TestParity_NothingBeforeInitialized`, `TestParity_ChannelTagEscaping` (in-process proxies) and the live check in [`manual-e2e-claude-channel.md`](manual-e2e-claude-channel.md) |

## Additional coverage (delivery-model correctness)

| Property | Why it matters | Proving test |
|----------|----------------|--------------|
| Bad token rejected | the token is the gate to every session | `TestParity_BadTokenRejected` |
| Revoked token | refused on the next call, its open stream closed | `TestScenarioRevokedToken` |
| Dedupe on redelivery | a lost ack makes the broker send a record again; it must not show twice | `TestScenarioLostAckIsDeduped` |
| Late joiner / `from end` / hand-over | topics replay, a new session continues where another stopped | `TestScenarioLateJoinerReplaysFromStart`, `TestScenarioFromEndSkipsHistory`, `TestScenarioSessionHandover` |
| Rewind | `from start` on a read topic shows it again, also when another client asks (stream surfaces), whether the records had arrived as backlog or live | `TestScenarioRewind` |
| Header and control-character safety | a body cannot forge a header or reach the terminal | `TestScenarioHeaderImitation`, `TestScenarioControlCharacters` |
| Rate limit, paging, retention | loop backstop, byte-budget pages, pruning | `TestScenarioRateLimit`, `TestScenarioPagedBacklog`, `TestScenarioRetention` |
| One push sink per session | a webhook ends a stream (the `cc` adapter and `pull --follow` say why), no stream attaches while it is active, clearing it lets one attach | `TestPushScenarioSinkExclusivity` |
| Webhook outage, disable, re-enable | a failing receiver is retried with the same `delivery_id` and catches up; sustained failure disables, `webhook set` re-enables | `TestPushScenarioWebhookOutageThenRecovery`, `TestPushScenarioWebhookDisableAndReenable` |
| Webhook rewind | a rewind delivers the records again under new `delivery_id`s | `TestPushScenarioWebhookRewindRedelivers` |
| Webhook bound to its token | logout or revoked tokens disable it and nothing more is posted; the messages wait | `TestPushScenarioWebhookStopsWhenTheTokenStops` |
| Webhook signatures | a changed body or timestamp fails the documented check; the standard format and `webhook test` verify | `TestPushScenarioWebhookTamperedBodyFailsTheSignature`, `TestPushScenarioWebhookStandardFormatAndTest` |
| Broker-checked surfaces drop `invalid` | the broker is the receiver on the webhook and the remote MCP and runs rule 1 itself | `TestPushScenarioBrokerCheckSurfacesDropInvalid` |
| Remote MCP | the stateless drain is at least once until its ack is passed, sends are unsigned, a revoked token stops it | `TestPushScenarioRemoteMCPDrainIsAtLeastOnce`, `TestPushScenarioRemoteMCPSendsUnsigned`, `TestPushScenarioRemoteMCPStopsWithTheToken` |

## Push-wake: in-process proxy vs. real session

The `claude/channel` push-wake cannot be unit-tested without a real interactive
`claude --dangerously-load-development-channels` session. `TestParity_PushWakeNotification`
asserts the automatable proxy: a message for a `cc` adapter produces exactly one
well-formed `notifications/claude/channel` notification with the right `content`
and `meta`. The final check, that the notification creates a turn in a live idle
session and that the `bus_*` replies work, is the manual checklist in
[`manual-e2e-claude-channel.md`](manual-e2e-claude-channel.md) (Post-Completion,
not automated).
