# CLAUDE.md — contributor / AI orientation

Knowledge base for working in this repo. Everything here is derived from the
current tree (code, `Makefile`, `cmd/`, `docs/`). When code and prose
disagree, the code wins — keep this file accurate.

## What this is

peerbus is an **agent-agnostic, durable message bus**. One long-lived broker
holds durable logs (topics, session inboxes, a broadcast log) in SQLite and
serves one HTTP/JSON API plus an SSE event stream. Thin clients sit on that
API: the `peerbus` CLI and two stdio MCP adapters (`--adapter=cc`, the Claude
Code `claude/channel` server with push; `--adapter=generic`, no push, the host
calls `bus_drain`). Identity is GitHub (device flow) or a static
`login:token` list. Every delivered message has a trust tier computed by the
receiver: `signed`, `attested` or `invalid`.

The broker is **managed and long-lived** (compose/s6), never spawned per
session. The broker/adapter split exists to design out the cc2cc orphaned
per-session-server bug; do not collapse it.

Read [`README.md`](README.md), [`docs/wire-protocol.md`](docs/wire-protocol.md)
(the v2 specification) and [`docs/cc2cc-parity.md`](docs/cc2cc-parity.md)
before changing behaviour. Do not duplicate the protocol here.

## Architecture map

- `cmd/peerbus` — the one multi-command binary: `serve`, `token list|revoke`,
  `audit verify`, `adapter --adapter=cc|generic`, and every client command
  (`login`, `logout`, `status`, `hmac`, `session`, `peers`, `topic`,
  `subscribe`, `unsubscribe`, `send`, `message get`, `pull`), which dispatch to
  `internal/cli`. `--version` works before subcommand parsing.
- `internal/wire` — protocol types: names and their validators, the payload
  (`BuildPayload`, `ParsePayload`), the message record, request and reply
  types of every operation, the error codes and their HTTP statuses.
- `internal/hmac` — HMAC-SHA256 sign/verify over bytes; `MinSecretLen = 32`.
- `internal/trust` — `Classify` (the tier rules), signers and verifiers.
- `internal/framing` — the delivery header, notice and prefixed body, channel
  content and meta, the MCP `Instructions` text.
- `internal/store` — SQLite (`modernc.org/sqlite`, WAL, no cgo): schema v2,
  identities, tokens, sessions, logs, messages, subscriptions and cursors,
  retention, the explicit v1 migration (`Migrate`, `OpenAudit`).
- `internal/identity` — the `Provider` interface, the allow/deny policy, the
  `static` provider, the `github` provider and `githubfake` (a fake GitHub for
  tests).
- `internal/audit` — append-only blake3 hash-chain
  (`hash = blake3(prev_hash || canonical_event)`).
- `internal/broker` — `Service` (one method per operation, transport
  independent), the HTTP layer, auth, sessions, topics, send, pull/ack, the
  stream hub, the rate limiter, the sweeper, config from `PEERBUS_*`.
- `internal/brokertest` — a real broker inside a test, with a controllable
  clock.
- `internal/client` — typed API client, SSE reader, `Sender`, `Follower`,
  `Receiver` (classify, drop invalid, dedupe).
- `internal/cli` — the client commands, config files and the config lock.
- `internal/mcp` — stdio MCP server and the `bus_*` tools.
- `internal/channel` — the `claude/channel` capability for the cc adapter.
- `internal/adapter` — the cc and generic modes and the mode registry.
- `internal/integration` — in-process cross-surface parity tests.
- `e2e` — real-binary end-to-end suite behind the `e2e` build tag.

Import graph (no cycles): `wire` ← `trust` ← `framing`; `wire`, `trust` ←
`client`; `store`, `identity`, `audit`, `wire` ← `broker`; `mcp`, `framing` ←
`channel`; `client`, `channel`, `mcp`, `framing` ← `adapter`; `client`,
`framing` ← `cli`; `cli`, `adapter`, `broker` ← `cmd/peerbus`. `broker` never
imports `client`.

## Build / test / run

```sh
make build            # bin/peerbus
make test             # go test ./... -race -count=1
make e2e              # go test -tags e2e -race -count=1 -timeout 300s ./e2e/...
make cross            # build and vet linux/darwin/windows x amd64/arm64, no cgo
make lint             # golangci-lint if present, else gofmt -l + go vet
make deploy-validate  # the s6 run script against a stand-in, and docker compose
                      # config -q (the latter skips and succeeds without docker)
gofumpt -l .          # prints nothing when formatted
```

CI (`.github/workflows/test.yml`) runs the unit suite as a matrix on ubuntu,
macos and windows (coverage floor 85% and upload on ubuntu only; the total is
about 93%), a `cross-build` job, an `e2e` job on ubuntu, and a
`release-config` job (`goreleaser check`, `make deploy-validate`, a build of
the image). `lint.yml` runs golangci-lint (`.golangci.yml`) and a gofumpt
check. The `e2e` build tag is set for vet (`go vet -tags e2e ./...`, in
`make cross` too) and for golangci-lint (`run.build-tags`), so the e2e files
are checked like the rest. The `go` directive in `go.mod` is the Go version CI
uses. `modernc.org/sqlite` is pure Go: **no cgo**.
The binary ships for linux, darwin and windows (amd64, arm64): write portable
code (`filepath`, `os.UserConfigDir`, `os.Interrupt` with `syscall.SIGTERM`,
no unix-only syscalls). A test that needs POSIX modes or signals skips on
windows with `t.Skip` and a reason.

Broker (exactly one provider):

```sh
PEERBUS_STATIC_TOKENS=alice:<32+ chars>,bob:<32+ chars> peerbus serve
PEERBUS_GITHUB_CLIENT_ID=<id> PEERBUS_GITHUB_ALLOWED_ORGS=example-org peerbus serve
peerbus audit verify [--db PATH]
peerbus token list|revoke --login LOGIN [--db PATH]
```

Broker env (`internal/broker/config.go`): `PEERBUS_LISTEN` (default
`127.0.0.1:47821`), `PEERBUS_DB` (`peerbus.db`), `PEERBUS_STATIC_TOKENS`,
`PEERBUS_GITHUB_CLIENT_ID`, `PEERBUS_GITHUB_ALLOWED_ORGS`,
`PEERBUS_GITHUB_ALLOWED_USERS`, `PEERBUS_GITHUB_DENIED_USERS`,
`PEERBUS_GITHUB_ORG_TOKEN`, `PEERBUS_GITHUB_RECHECK` (1h),
`PEERBUS_GITHUB_URL`, `PEERBUS_GITHUB_API_URL`, `PEERBUS_TOKEN_TTL` (0),
`PEERBUS_RETENTION` (720h), `PEERBUS_SESSION_TTL` (720h), `PEERBUS_RATE_LIMIT`
(30; 0 off), `PEERBUS_RATE_WINDOW` (10m), `PEERBUS_MAX_MESSAGE_BYTES`
(262144). Both providers or neither, and `PEERBUS_TOKENS` (v1), are fatal
config errors. The broker never reads `PEERBUS_HMAC_SECRET`; `serve` warns
when it is set. `token` and `audit verify` read `--db`, not `PEERBUS_DB`.

Client env: `PEERBUS_CONFIG_DIR`, `PEERBUS_URL`, `PEERBUS_TOKEN`,
`PEERBUS_HMAC_SECRET` (at least 32 bytes), `PEERBUS_SESSION`. `PEERBUS_NAME`
(v1) is an exit-2 error in an adapter. Adapters fail fast (exit 2) on a
missing broker address, token or (generic) session, a short HMAC secret, a
missing or unknown `--adapter`.

## Load-bearing invariants — do NOT break

- **Signatures cover the exact payload string.** The sender produces the
  payload JSON text; a signature is over its UTF-8 bytes. Never decode and
  re-encode a payload to verify or to store it (key order and escaping would
  change). The payload must be valid UTF-8 and have no repeated top-level
  member.
- **The broker stores and returns payload bytes verbatim.** It never mutates
  a signed payload. Its own attestation (`attestation.from`, `sig_check`) sits
  beside the payload, outside any signature.
- **The sender is bound to the authenticated identity.** A payload `from` that
  is not `<login>/<session>` of the caller is `sender_mismatch`.
- **Peer names are canonical lowercase** in the login part, everywhere on the
  wire. The broker never rewrites a name inside a payload; the CLI lowercases
  the login part of `--to` before it builds the payload.
- **Ack by `(log, seq)`, dedupe by message id, never ack past an unconsumed
  record.** Acks are cumulative per log (`max(cursor, seq)`). A consumer that
  fails on a record stops and re-reads from its cursor.
- **The seen-id cache holds an id only while its ack is outstanding.** When the
  ack is confirmed the id is forgotten (`Receiver.Forget`), so a rewind
  (`subscribe` with `from`) is surfaced again. At `caught-up` the follower
  empties the cache (`Receiver.ForgetAll`). The generic adapter keeps the
  pending batch and flushes it before `bus_subscribe` with `from` and before
  `bus_unsubscribe`.
- **One stream per session, attached to the hub before its backlog is read.**
  Streams re-check the token and the policy on every keep-alive.
- **Single audit writer.** One broker-owned `audit.Appender`. No second process
  appends audit rows: `peerbus token revoke` writes none, so an operator
  revocation is not audited. Do not add a second concurrent writer.
- **Migration only through `serve`.** `store.Open` refuses a v1 database
  (`ErrNeedsMigration`) and a newer one (`ErrNewerSchema`); `OpenAudit` opens
  any version and changes nothing.
- **Exact-match protocol version `v2`**, no negotiation.
- **Broadcast has no backfill.** A session reads the broadcast log from the
  head at the moment the session was created.
- **No echo.** `Unread` leaves out the session's own messages on every log.
- **A subscribed topic is never pruned.** A topic goes only when it has no
  messages, no subscriptions and no activity inside the retention window.
- **The broker is a managed long-lived service, never per session.**
- **Invalid messages are dropped before any surface.** The client library logs
  them, acks them and moves on. The tier is computed by the receiver
  (`trust.Classify`), including the check that a direct message names the
  receiving session.
- **Body lines are prefixed and escaped.** Every body line starts with `| `;
  line breaks of every Unicode kind become `\n`; other control characters and
  invalid UTF-8 become U+FFFD, so no control character of a body reaches a
  surface. Inside the channel tag the body is also escaped (`&`, `<`, `>`).
- **The cc adapter pushes nothing before `notifications/initialized`**, and
  counts a push as consumed only when the write to stdout succeeded.
- **A stored token is sent only to the broker that issued it** (`cli.sameBroker`).
  `logout` revokes the stored token only and never touches `PEERBUS_TOKEN`.
- **Config files change only through `cli.UpdateCredentials` /
  `cli.UpdateBindings`**, under the lock of the config directory.
- **Login reuse is handled inside the store call** that records the new holder
  (`UpsertIdentity`, `SyncStaticTokens`): tokens, sessions, cursors and inbox
  of the former holder are deleted in the same transaction.

## Patterns and pitfalls

- **A page is bounded by records and by bytes.** `store.Unread` takes a limit
  and a byte budget (`Config.pageBytes`, 1 MiB, unexported) and always returns
  the first unread message. Only `more` says whether a client has everything;
  never treat a short page as the end. Tests make a page end early with
  `broker.WithPageBytes` / `brokertest.WithPageBytes`.
- **Deadlines live in the HTTP layer.** The read deadline of a request body is
  set in `api.ServeHTTP` before the path is looked at, and the write deadline
  in `writeJSON`; both scale with size. A handler adds none of its own.
- **Moving a cursor and reading the stream are ordered by one lock.** Code that
  places a cursor (`subscribe`, `unsubscribe`) holds `hub.holdPlacement` from
  before the store write until `subscriptionChanged` has told the stream, or
  the stream resends records that were already acked.
- **Test knobs are unexported or injected, never environment variables.**
  `broker.Config` timing fields, `client.Client.CallTimeout` and
  `StreamIdle`, `cli.Env.Now` and `cli.Env.Sleep`. A test never waits on real
  time to get a deterministic result.
- **Test secrets are built, not written.** The secret scanner blocks a literal
  32-character secret in a test; build it with `strings.Repeat`.
- **Windows.** A config file is replaced through `renameOver`, which retries
  the rename on windows (a reader can hold the file for an instant). The `e2e`
  suite needs POSIX signals and exits 0 on windows.
- **Argument errors of an MCP tool are in-band** `isError` results, not
  JSON-RPC errors. With `WithoutDrain` (cc adapter) `bus_drain` is an unknown
  tool, not an inert one.

## Testing conventions

- Table-driven tests; every package has tests; all must pass including
  `go test -race ./...` before a change lands.
- Broker-facing tests use `internal/brokertest` (a real broker, a SQLite file
  in a temp dir, a clock the test moves) and `githubfake` for the GitHub
  provider.
- The `--adapter` mode registry (`internal/adapter/mode.go`) is a **package
  global**. A test that `Register`s a mode restores state with
  `unregisterMode(name)` in `t.Cleanup`.
- No `time.Sleep` as synchronisation; every test that waits has a timeout.
- The real-binary suite is `e2e/` behind `-tags e2e` (`make e2e`).

## Commit convention

Scoped Conventional Commits, **lowercase** description: `feat(scope): ...`,
`fix(scope): ...`, `docs: ...`. No `Co-Authored-By` trailer.

## Public repo rule

No company, host, private-network or person names in code, tests, fixtures, docs or
commit messages. Use `alice`, `bob`, `example-org`, `broker.example` and the
topic `conflict/widgets/12+15`.

## Claude channel schema (authoritative source)

[`CHANNELS_SCHEMA.md`](CHANNELS_SCHEMA.md) is the authoritative `claude/channel`
wire schema, summarized for the cc adapter in
[`docs/spikes/claude-channel-handshake.md`](docs/spikes/claude-channel-handshake.md).
Real interactive-Claude verification is manual only: see
[`docs/manual-e2e-claude-channel.md`](docs/manual-e2e-claude-channel.md). The
schema itself is covered by automated tests
(`internal/channel/channel_test.go`).
