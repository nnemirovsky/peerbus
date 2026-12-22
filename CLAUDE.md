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
calls `bus_drain`). Identity is GitHub (device flow), any OpenID Connect
issuer (`oidc`) or a static `login:token` list. Every delivered message has a trust tier computed by the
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
  (`login`, `logout`, `status`, `hmac`, `key init|show|fetch|pin|unpin|pins`,
  `session`, `peers`, `topic`, `subscribe`, `unsubscribe`, `send`,
  `message get`, `verify`, `pull`, `webhook set|show|clear|test`, `mcp-config
  claude|codex|stdio|remote`), which dispatch to `internal/cli`. `--version`
  works before subcommand parsing.
- `internal/wire` — protocol types: names and their validators, the payload
  (`BuildPayload`, `ParsePayload`), the message record, request and reply
  types of every operation, the error codes and their HTTP statuses
  (`IsCode` matches one), and every constant both sides of the API need (the
  paths, the header values, the limits, `DefaultSource`, the `from` words).
  A value the broker and a client must agree on is defined here, once.
- `internal/oauth` — the pure protocol pieces of the OAuth facade of the remote
  MCP (no I/O, no state): `ValidPublicURL` and `CanonicalResource`,
  `ValidateRedirectURI` and `MatchRedirect` (RFC 8252 loopback ports), the S256
  PKCE checks, `ValidScope` and `ValidClientName`, the parsers of the
  registration, authorization, token and revocation requests, the metadata
  documents (`NewProtectedResource`, `NewAuthorizationServer`), `Error` and the
  codes, `AppendQuery`, and the client ID metadata document rules
  (`ValidCIMDClientID`, `ParseClientDocument`, `CacheLifetime`), and the page templates
  (`pages/*.tmpl`, `html/template`, embedded). No error of it
  quotes its input: a value may hold a code, a token or a verifier.
- `internal/oidc` — the pure protocol pieces of the OpenID Connect provider (no
  I/O, no state, one dependency: `github.com/go-jose/go-jose/v4`): `ValidIssuer`,
  `DiscoveryURL` and `ValidEndpoint`, `ParseDiscovery` (`Discovery`:
  `DeviceFlow`, `CodeFlowS256`, `IssParameter`, `OfflineAccess`, `AuthMethod`),
  `ParseJWKS` and `KeySet.Key` (the algorithms `RS256`, `ES256`, `EdDSA` only),
  `VerifyIDToken` (`Expect`, `Claims`: `String`, `Strings`, `Bool`),
  `ParseAuthParams`, `ParseScopes`, `Scopes`, `ConsentPrompt` and
  `ParseTokenAnswer` (`TokenAnswer`, `TokenError`) and `RotatedRefreshToken`
  (the refresh token of a `200` that `ParseTokenAnswer` refuses). No error of it quotes its
  input, and `Claims` and `TokenAnswer` print as a fixed word in every
  formatting path.
- `internal/version` — the build version (`Version`, stamped with `-ldflags
  -X` by goreleaser and by the `VERSION` build argument of the Dockerfile;
  `Dev`, the version of an unstamped build) and the launch variables the CLI
  and the cc adapter both read: `EnvPluginVersion` and `EnvPluginID` (set by
  the plugin's launcher, read through `Plugin`, which trims them, so a blank
  value is unset for both), `EnvServerName` and `DefaultServerName`.
- `internal/hmac` — HMAC-SHA256 sign/verify over bytes; `MinSecretLen = 32`.
- `internal/sshsig` — the OpenSSH `sshsig` blob with the namespace `peerbus`:
  `Sign`, `Parse`, `Sig.Verify`, `Fingerprint`, and the two refusal classes
  (`ErrInvalid`, `ErrUnsupported`). Math only; whether a key belongs to a
  sender is not its business. Pulls in `golang.org/x/crypto/ssh` (pure Go).
- `internal/keys` — where a sender's SSH keys come from: the `Resolver`
  interface, `GitHub` (signing keys, then authentication keys only on an empty
  signing list), `Cache` (TTLs, miss refresh, failure backoff, coalesced
  lookups on a detached context), `Static` (`PEERBUS_STATIC_KEYS`), `Pins`
  (pure data of `pins.json`) and `Lookup` (pins first). No file I/O.
- `internal/trust` — `Classify` (the tier rules), signers and verifiers
  (`HMACVerifier`, `SSHSigner`, `SSHVerifier`), `Binding` and `Result`
  (`KeyFP`, `KeySource`, `Unchecked`).
- `internal/framing` — the delivery header, notice and prefixed body, channel
  content and meta (the `Meta*` keys), the MCP `Instructions` text (and
  `InstructionsNoPush`, `RemoteInstructions`; constants built from `Preamble`
  and the rules that `Rules()` lists), `BrokerItem` (what the broker's own surfaces carry of
  a record: the record, `broker_check` and the broker-framed `text`), and
  `framing.JSON`, the one encoder for JSON that leaves the process with a
  sender's string in it.
- `internal/store` — SQLite (`modernc.org/sqlite`, WAL, no cgo): schema v2,
  identities, tokens, sessions, logs, messages, subscriptions and cursors,
  the `webhooks` table (one sealed webhook per session, its generation `id`)
  and the `placements` table (the rewind counts of `delivery_id`), retention,
  the explicit v1 migration (`Migrate`, `OpenAudit`). `oauth.go` holds the
  tables of the OAuth facade (`oauth_clients`, `oauth_codes`, `oauth_grants`,
  `oauth_tokens`, in `schema_added.sql`) and their calls: registration and
  eviction, `IssueCode` and `LoginWithCode`, `ExchangeCode` and `Refresh` (the
  account checked in the transaction), the revocations with their reasons, and
  `PruneOAuth`. `oidc.go` holds the `oidc_refresh` table (the sealed refresh
  token of an OIDC login, one row, its generation `id`, a `state` for the
  re-check), `oidc_groups_seen` (the groups claim a re-check of that login
  carried) and `oidc_released` (a released login name), and their calls:
  `SealedRefresh`, `NameRule` and `ErrNameHeld` (passed to `Login` and
  `LoginWithCode`), `ListRefresh`, `RotateRefresh`, `PruneRefresh`, and the
  revocation reasons of the OIDC re-check. It imports no `identity` and never
  sees a plain token.
- `internal/identity` — the `Provider` interface, the allow/deny policy, the
  `static` provider, the `github` provider and `githubfake` (a fake GitHub for
  tests). The OIDC provider: `oidc.go` (`OIDC`, `NewOIDC`: discovery, the key
  cache, the device flow, `AuthURL` and `Exchange`, `CheckRefresh`, `Allowed`),
  `oidcpolicy.go` (`OIDCPolicy`: `Login`, `Admit`, `Check`, `Recheck`,
  `LoginClaimError`; `ViaGroup` and `ViaDomain` are in `identity.go` with
  `ViaOrg`, and `OIDCSubject` and `OwnsOIDCSubject` build and read the
  `<issuer>#<sub>` Subject), `upstream.go` (`Upstream`, the refresh
  token that prints as `[redacted]` in every formatting path, and the optional
  interfaces `CodeFlow` and `RefreshChecker`, with `DeviceFlowOf` and
  `CodeFlowOf`), `device.go` (the RFC 8628 state machine that `github.go` and
  `oidc.go` share, over outcomes: each provider brings its own request and
  decoder) and `oidcfake` (a fake issuer for tests: discovery, JWKS, device,
  authorize, token with PKCE and rotation, userinfo, and a knob for each
  misbehaviour, and `Issued`, every token it handed out, for the secret
  scans; it imports no package of this module, so tests of `identity` can
  import it).
- `internal/audit` — append-only blake3 hash-chain
  (`hash = blake3(prev_hash || canonical_event)`).
- `internal/broker` — `Service` (one method per operation, transport
  independent), the HTTP layer, auth, sessions, topics, send, pull/ack, the
  push hub (streams and webhook sinks), the rate limiter, the sweeper, config
  from `PEERBUS_*`. Webhooks: `webhook.go` (the API and the sink rules),
  `webhooksink.go` (the hub's webhook sinks, their workers' lifecycle and the
  per-session change lock), `deliverer.go` (one worker per webhook sink).
  The OAuth facade (on with `PEERBUS_PUBLIC_URL`): `oauth.go` (config, routes,
  metadata, the challenge), `oauthclients.go` (registration, the CIMD fetch and
  its LRU), `oauthpending.go` (the pending authorizations), `oauthauthorize.go`
  (the authorize request, the pages' handlers, the sign-in), `oauthtoken.go`
  (the token and revoke endpoints) and `oauthauth.go` (`authenticateMCP`,
  `authenticateFacade`, `recheckGrant`, `ownerOf`); `grantUsable` and
  `checkAccount` are in `auth.go`; its tables and calls are `internal/store/oauth.go`.
  The OIDC provider: `oidc.go` (its config, the pins and the sealing of the
  stored refresh tokens, and the re-check: `RecheckRefresh`, one round over
  the stored refresh tokens, its warnings in `recheckRound`, `applyRecheck`
  and `revokeRechecked`, and `StallLimit`, which `token list` shows too;
  `RunBackground` in `sweeper.go` ticks it every `OIDCRecheck`,
  `ticksOIDCRecheck`) and `oidclogin.go` (the browser login: `auth/browser/start`
  and `finish`, the maps of pending browser logins and of sign-ins at the issuer,
  `/oidc/login` and `/oidc/callback` with its two targets, the CLI's result page and
  the facade's continue page); the facade's issuer sign-in is
  `serveAuthorizeOIDCGo` in `oauthauthorize.go`, and `completeSignIn` there
  records a sign-in for both the device poll and the callback. `detach` in
  `server.go` gives a device poll or a code exchange a context its caller
  cannot cancel and the server's shutdown still ends.
  Remote MCP: `mcp.go` (the HTTP
  handler at `/mcp`) and `mcpbus.go` (the per-request `mcpBus` over `Service`,
  the ack token of the stateless drain); `surface.go` holds the broker-side
  classification (`surfaced`, `surfaceOf`) of both, whose items are
  `framing.BrokerItem` (the record, `broker_check` and framed `text`).
- `internal/brokertest` — a real broker inside a test, with a controllable
  clock, probes of a session's state and the one polling wait
  (`Eventually`); `WithWebhooks` (webhooks on for the loopback network),
  `SetWebhook`, `ClearWebhook` and `WithDeliveryBackoff` for webhook tests;
  `WithOAuth` (the facade on, with the broker's own address as the public
  URL) and `WithServiceOptions` (a `broker.Option` passed through, such as
  `broker.WithCIMDClient`); `WithOIDC(policy, opts...)` (an OIDC broker on a
  fake issuer, `OIDC()` the fake, and `Token(login)` logs in through the device
  flow as it does for GitHub).
- `internal/client` — typed API client, SSE reader, `Sender`, `Follower`
  (which treats `webhook_active` as final, like a refused token),
  `Receiver` (classify, drop invalid, dedupe), `Backoff` (the jittered pause
  of every retry loop), `BrokerLogin` (the login a client works as) and
  `Endpoint` (the URL of an API path under a broker address, which
  `mcp-config remote` uses too).
- `internal/cli` — the client commands, config files and the config lock;
  `cli.Dial`, the start-up every client process shares; `browserlogin.go` is
  `login --browser` (the loopback listener, the state and verifier, the finish).
- `internal/mcp` — the `bus_*` tools (one table, `tools`, holds the listing and
  the handler of each) and two users of it: `mcp.Core`, the JSON-RPC
  dispatch that holds no connection (`Handle`; `HandleHTTP`, which also
  checks the `MCP-Protocol-Version` header and gives the HTTP status; one
  option type, `CoreOption`, for every setting: `WithVersions`,
  `WithInstructions`, `WithServerName`, `WithChannelCapability` and
  `WithRemote`, the last the stateless revision, responses ignored and the
  batch bounds, the broker's alone), and the stdio `Server`, which
  keeps its read loop, call queue, cancellation and `Undelivered` bookkeeping
  and calls the core. Tools are offered by optional interfaces of the bus:
  `Drainer` (stdio `bus_drain`), `AckDrainer` (stateless `bus_drain`),
  `MessageGetter`, `Webhooks`. `stateless.go` is the 2026-07-28 revision,
  which the stdio server never enables.
- `internal/seal` — AES-256-GCM sealing at rest (`Key`, `ParseKey`, `Seal`,
  `Open`, `ErrOpen`), a 32-byte key and additional data that binds a blob to
  its owner. It imports nothing of this module. The webhook URL and secret
  are sealed with it, and so is an OIDC login's refresh token.
- `internal/webhook` — the delivery body (`Build`, `BuildTest`), the two
  signature formats (`github`, `standard`) as one `Signature` value checked by
  `NewSignature`, the secret rules (`ParseSecret`), the `Signer` a
  `Signature` makes from a secret that parses (the only way to sign), the
  destination policy
  (`PEERBUS_WEBHOOK_ALLOW`),
  the guarded dialer and HTTP client and the classified errors
  (`ErrorClass`); the sealing of URL and secret
  (`PEERBUS_WEBHOOK_KEY`) is `internal/seal`. The same
  client makes the broker's fetch of a client metadata document of the OAuth
  facade: `PublicOnly` (any host name, the dialed address public global
  unicast only) and `Client.Get` (a `Response` of status, headers and body,
  `ErrResponseTooLarge` past its limit). No network call of its own besides
  the client it builds.
- `internal/mcptest` — the one MCP host for tests (adapter, integration, e2e).
- `internal/oauthtest` — the one OAuth client for tests of the MCP facade:
  `Client` (`Discover` from a 401, `Register` or `UseCIMD`, `Authorize` with a
  `How` of `GitHub`, `Paste`, `Issuer` or `Cancel`, `Exchange`, `Refresh`,
  `Revoke`, `CallMCP`; a form post redirected to another origin is
  `ErrFormAction`, as form-action 'self' blocks it), the options that make a
  request wrong in one way, and
  `DocumentServer` for CIMD. It imports `oauth` and `wire` and no broker
  package; tests only.
- `internal/channel` — the `claude/channel` capability for the cc adapter and
  the adapter's own notices.
- `internal/adapter` — the cc and generic modes, the mode registry, the
  start-up both modes share (`connect.go`) and the push decision (`push.go`,
  `procread_*.go`).
- `internal/integration` — in-process cross-surface parity tests.
- `.claude-plugin/` — the Claude Code plugin: `plugin.json` (the one version),
  `marketplace.json` (the `github` source with `ref` = `v<version>`) and
  `mcp.json` (the cc adapter through the launcher). There is no root
  `.mcp.json`: Claude Code would load it as a project server of the checkout
  and start a second adapter next to the plugin's.
- `skills/` — the plugin's skills, `peerbus` (send and receive) and
  `peerbus-setup`. `scripts/` — `peerbus` (the launcher) and `install.sh`
  (the checked download); both POSIX `sh`, tested from Go.
- `internal/claudeplugin` — the manifests reader, the renderers of the files
  made from `internal/framing` (the rules region of `skills/peerbus/SKILL.md`
  and `docs/integrations/agents-snippet.md`), the drift check and the release
  tag check; `internal/claudeplugin/gen` is the `go generate` and `-check-tag`
  command. Its exported names are those used outside it: the path constants
  of the files it reads and renders (tests use them instead of writing the
  paths), the rules markers, `ReadManifests`, `Write` and `CheckTag`. `mcp.ToolNames` (every tool the package can offer) and
  `cli.Commands` (the command table, with a check of every usage line against
  its flags) are what the skills drift test compares the skills with. `status`
  reports a `mode` (see `docs/integrations/cli.md`) that the usage skill
  branches on.
- `e2e` — real-binary end-to-end suite behind the `e2e` build tag.

Import graph (no cycles): `wire` ← `keys`; `wire` ← `oauth`; `oauth`, go-jose ← `oidc`; `sshsig`, `keys`, `wire` ←
`trust` ← `framing`; `sshsig`, `keys`, `wire`, `trust` ← `client`; `framing`,
`trust` ← `webhook`; `store`, `identity`, `audit`, `wire`, `sshsig`, `keys`,
`mcp`, `framing`, `trust`, `webhook`, `seal`, `oauth`, `oidc`, `version` ← `broker`; `framing`, `wire`,
`version` ← `mcp`; `version` ← `adapter`; `framing` ← `claudeplugin` ←
`claudeplugin/gen`;
`oauth`, `wire` ← `oauthtest`; `mcp`, `framing`, `trust`, `wire` ← `channel`; `client`, `channel`, `mcp`, `framing` ←
`adapter`; `client`, `framing`, `keys`, `sshsig`, `oauth` ← `cli`; `oidc`,
`wire` ← `identity` (`store` imports no `identity`, and `identity` no `store`);
go-jose ← `oidcfake` (it imports no package of this module, so the tests of
`identity`, which are `package identity`, can import it); `cli`,
`adapter`, `broker`, `framing` ← `cmd/peerbus` (`framing` for the grant list
of `token list`); the tests of `cmd/peerbus` (the skills drift test)
also import `cli`, `mcp`, `adapter`, `claudeplugin`, `version`, `webhook` and
`wire`, and the tests of `cli` and `e2e` import `claudeplugin` (for its path
constants and `ReadManifests`). `sshsig` imports no package of this module.
`broker` never imports `client`. `mcp` never imports `broker`, so the broker
can serve it. `mcptest` and `oauthtest` are imported by tests only. `oauth`
imports `wire` alone (no `framing`: a client name is refused, not rewritten);
`cli` takes `IsLoopbackHost` and `ValidPort` from it for `login --paste`.

## Build / test / run

```sh
make build            # bin/peerbus
make test             # go test ./... -race -count=1
make e2e              # go test -tags e2e -race -count=1 -timeout 300s ./e2e/...
make cross            # build and vet linux/darwin/windows x amd64/arm64, no cgo
make lint             # golangci-lint if present, else gofmt -l + go vet
make deploy-validate  # the s6 run script against a stand-in, and docker compose
                      # config -q (the latter skips and succeeds without docker)
make generate         # go generate ./...: renders the files made from
                      # internal/framing; TestRenderedFilesAreCurrent is the check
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
(262144), `PEERBUS_STATIC_KEYS` (`login=<type> <base64> [comment];...`,
static provider, where every login must be in `PEERBUS_STATIC_TOKENS`, or an
OIDC broker, where only its syntax is checked and it is the broker's own
`sig_check` source; a GitHub broker refuses it) and
`PEERBUS_REQUIRE_SIGNED` (`1`/`true`/`on` or `0`/`false`/`off`; anything else
is fatal), `PEERBUS_WEBHOOK_ALLOW` (webhook destinations: exact names,
`*.domain` patterns, CIDRs; empty = webhooks off), `PEERBUS_WEBHOOK_KEY` (32
bytes, base64; required with the allowlist, fatal otherwise), `PEERBUS_MCP`
(on by default; `1`/`true`/`on` or `0`/`false`/`off` in any case, anything
else is fatal) and `PEERBUS_MCP_ALLOWED_ORIGINS` (the `Origin` values `/mcp`
accepts; empty refuses any; no CORS preflight is answered, so the list is for
clients outside a browser), `PEERBUS_PUBLIC_URL` (the external base URL: an
absolute `https` URL, or `http` on a loopback host, no query, fragment or user
info, path segments plain (no `;`, which a cookie path drops), canonicalized; it is the OAuth issuer, `<it>/mcp` the resource, setting it
turns the OAuth facade on while the remote MCP is on, anything else is fatal; the
broker learns its URL from it only) and `PEERBUS_OAUTH_CIMD` (on by default,
the same switch syntax as `PEERBUS_MCP`; off refuses URL client ids). On a GitHub broker the key lookups use `PEERBUS_GITHUB_API_URL` and
`PEERBUS_GITHUB_ORG_TOKEN` (`serve` warns when it is unset; a 401, or a 403
that is no rate limit, of a lookup with the token is a refused token, not
final, logged at Warn like a final lookup failure). The OIDC provider is
selected by `PEERBUS_OIDC_ISSUER` (an `https` URL, or `http` on a loopback host;
byte for byte the `issuer` of its discovery document) and takes
`PEERBUS_OIDC_CLIENT_ID` (required), `PEERBUS_OIDC_CLIENT_SECRET` (unset: a
public client), `PEERBUS_OIDC_SCOPES` (`profile,email`; `offline_access` is
added while the re-check is on and the issuer lists it),
`PEERBUS_OIDC_AUTH_PARAMS` (a query string; a name the broker sets is fatal),
`PEERBUS_OIDC_LOGIN_CLAIM` (`preferred_username`, or `email-local` with exactly
one allowed domain), `PEERBUS_OIDC_GROUPS_CLAIM` (`groups`),
`PEERBUS_OIDC_ALLOWED_USERS`, `_DENIED_USERS`, `_ALLOWED_GROUPS`,
`_ALLOWED_DOMAINS` (at least one of users, groups and domains),
`PEERBUS_OIDC_REQUIRED_CLAIMS` (`claim=value` pins), `PEERBUS_OIDC_RECHECK`
(`1h`, or `off` in any case: no refresh tokens, and `PEERBUS_TOKEN_TTL` is
required) and `PEERBUS_OIDC_KEY` (32 bytes, base64; seals the stored refresh
tokens, required while the re-check is on, ignored with a warning when it is
off). `PEERBUS_PUBLIC_URL` also turns on its browser login, with the callback
`<it>/oidc/callback`. A variable of another provider is named in a start warning
and ignored. Two providers or none, and `PEERBUS_TOKENS` (v1), are fatal config
errors. The broker never reads
`PEERBUS_HMAC_SECRET`; `serve` warns when it is set. `token` and `audit
verify` read `--db`, not `PEERBUS_DB`.

Client env: `PEERBUS_CONFIG_DIR`, `PEERBUS_URL`, `PEERBUS_TOKEN`,
`PEERBUS_HMAC_SECRET` (at least 32 bytes), `PEERBUS_SESSION`,
`PEERBUS_SSH_KEY` (a key file path, a public key path or a `SHA256:`
fingerprint of a key in ssh-agent; SSH beats HMAC when both are set),
`PEERBUS_ACCEPT` (`any` or `signed`, anything else exit 2) and
`PEERBUS_GITHUB_API_URL` (the client's own GitHub API address; it beats the
one `peerbus login --github-api-url` recorded and never turns GitHub lookups
on; one that is no http or https URL with a host is exit 2). The cc adapter also reads `PEERBUS_PUSH` (see the invariant on push; set
it on the launch, never in the `env` block of `.mcp.json`) and
`PEERBUS_SERVER_NAME` (the key of the server in `.mcp.json`, default
`peerbus`, which the channel flag names). `PEERBUS_NAME` (v1) is an exit-2
error in an adapter; the CLI commands do not read it. Adapters fail fast
(exit 2) on a missing broker address, token or (generic) session, a short
HMAC secret, a `PEERBUS_SSH_KEY` that cannot sign (its value is never
repeated), a `PEERBUS_ACCEPT` that is not `any` or `signed`, a GitHub API
address that is no http or https URL with a host, a missing or
unknown `--adapter`, and (cc) a `PEERBUS_PUSH` that is none of
`1`/`true`/`on`/`0`/`false`/`off`. They do not need the broker at start: a
mode serves MCP at once and connects next to it, with retries, and exits 1
only on an answer that will not change (a refused token). There is no token
flag: a token comes from `PEERBUS_TOKEN` or the credentials file.

Plugin env (the launcher, `scripts/peerbus`, sets the first two; nothing else
does): `PEERBUS_PLUGIN_VERSION` is the version of `plugin.json`, read by
`status` and by the push decision, and its presence means "this adapter runs
under the plugin". `PEERBUS_PLUGIN_ID` is `<plugin>@<marketplace>`, derived by
the launcher (step 1b of its comment: the cache path of an installed plugin, or
`peerbus@inline` from `CLAUDE_PLUGIN_DATA` under `--plugin-dir`), unset when it
cannot tell; only the push decision reads it. `PEERBUS_BIN` (one explicit
binary, no fallback) and `PEERBUS_INSTALL_DIR` (where the launcher looks and
`install.sh` installs, default `~/.local/bin`) are read by the launcher and the
installer only; both must be absolute paths, and the launcher refuses a
relative one, which would name a file of the directory it runs in (`is_abs`:
`/...`, and a drive-letter or UNC path only when `uname -s` names the sh of
Git for Windows, MSYS2 or Cygwin). The binary never reads the last two.
`is_abs`, `manifest_version` and `installed` are the same text in both
scripts (`TestScriptsShareFunctions`), so the installer's notes say what the
launcher does.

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
- **A cursor never passes a record that was not handed to its session since
  the cursor was placed.** Two rules in the store keep an ack from an earlier
  state from doing that. A log name never numbers again: a removed log leaves
  its head in `retired_logs`, and `insertLog` starts a log of that name from
  it, so `(log, seq)` names one message for good. And a cursor placed below
  the head starts a replay (`replays`): `store.Ack` does not apply an ack
  beyond what was handed out since (`Service.handing`, `store.Handed`). Code
  that hands records to a session (a new delivery path) calls `handing`
  before they leave; code that removes a log calls `retireLog`.
- **The seen-id cache holds an id only while its ack is outstanding.** When the
  ack is confirmed the id is forgotten (`Receiver.Forget`), so a rewind
  (`subscribe` with `from`) is surfaced again. At `caught-up` the follower
  empties the cache (`Receiver.ForgetAll`). The cache is a plain set and never
  evicts: an evicted id is a redelivery shown twice.
- **The generic adapter acks a batch on the next drain and at no other time.**
  It acks nothing when it ends (stdin closed, a signal): a host that crashed
  in the middle of a batch closes the pipe like one that exits in good order.
  The batch comes again at the next start. A duplicate is acceptable, a loss
  is not. Do not add an ack on shutdown, or before a cursor move:
  `bus_subscribe` with `from` and `bus_unsubscribe` ack nothing. They note the
  topic (`genericBus.cursorMoved`), and the next drain drops the pending ack
  and the cached ids of that topic before anything else, so the replay is not
  taken for a redelivery when the ack of the old batch fails.
- **A drain whose result did not reach the host is taken back.** What a drain
  returns is pending at once, so the MCP server tells the bus when the reply
  of a `bus_drain` was not written or the host withdrew the call, before the
  reply or after it (`mcp.Drained.Undelivered`, `onUndelivered`). The batch
  then leaves the pending acks and the seen-id cache and comes again. A tool
  whose reply hands something over that must not count as received on a lost
  reply registers with `onUndelivered`; never ack on the strength of a reply
  that may not have been written. The replies of a JSON-RPC batch are written
  together after its last member ran, so a batch drains once: a second
  `bus_drain` in it is refused before it reaches the bus
  (`mcp.batchState`), and each `tools/call` of a batch is a call of its own
  for `notifications/cancelled` and for `onUndelivered`.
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
  receiving session. A lookup by id (`message get`) has no receiving session
  and skips only that check; its `--json` form is the one place an invalid
  record is printed, always with `"tier":"invalid"`, the reason and no framed
  text. Nothing prints a record that was not classified.
- **An identity is the account, not the name.** A GitHub identity is bound to
  the numeric id (`Subject`); a login name can pass to another account. A
  decision about an identity that is taken by name (the org member check of
  the re-check) is confirmed against the id (`GitHub.holderOf`) before it
  keeps anybody's access. An answer that decides nothing never revokes. The
  results of a re-check are applied to the account they were decided about:
  `store.SetIdentityChecked` and `store.RevokeTokensOf` take the identity and
  change the login only while its row still has that provider and subject, in
  one statement or transaction, because the provider is asked under no hold
  and the login can change hands meanwhile. `RevokeTokensFor` (by name) is
  for the operator command alone.
- **A minted cc session name is minted once per run** (`ccMode.mint`) and
  tried again as it is while the broker cannot be reached: a create whose
  answer was lost may have been carried out, and another name would leave
  that session behind. `session_exists` for a name with an unanswered create
  is settled by the age of the session on the broker's clock
  (`ccMode.createdHere`); any other `session_exists` rotates the name.
- **Body lines are prefixed and escaped.** Every body line starts with `| `;
  line breaks of every Unicode kind become `\n`; a tab stays; other control
  characters and invalid UTF-8 become U+FFFD, so no control character of a
  body but the tab reaches a surface. Inside the channel tag the body is also
  escaped (`&`, `<`, `>`). JSON that carries a sender's string out of the
  process (`pull --json`, every line of the MCP server) goes through
  `framing.JSON`, which escapes DEL and the C1 controls.
- **`source` is a label the sender chose.** Only `from` (bound to the
  authenticated login) and the tier say who sent a message. Nothing keys a
  rule on `source`, and in the channel meta it is `msg_source`, because Claude
  Code sets the `source` attribute of the tag itself.
- **Receivers never take keys or verdicts from the broker.** The tier of an
  `sshsig` message comes from the receiver's own key sources (pins, and GitHub
  fetched by the client itself). `attestation.sig_check` and `key_fp` are the
  broker's claim, shown for information (`verify`) and never used to decide.
  `info` names no key server; the client takes only `require_signed` from it,
  for `status`.
- **The provider is recorded only at `peerbus login`.** `saveLogin` writes
  `provider` (from `info.auth.provider` of the broker logged in to) together
  with `url`; `Resolve` returns it only when the resolved URL is `sameBroker`
  with `creds.URL`; nothing reads `info` for it afterwards. Without it (old
  credentials, env-only clients, another broker) a receiver uses pins only.
  `logout` keeps it. A pin of one broker is invisible for another; the
  GitHub API URL is the client's own: `PEERBUS_GITHUB_API_URL`, else the
  `github_api_url` that `saveLogin` recorded from the user's own
  `--github-api-url` or environment (never from the broker, for a `github`
  provider only, bound to the URL like `provider`), else github.com. With a
  `github` provider and github.com, `status` and the adapter start log warn
  (`cli.DescribeKeys`, the one wording of both): a GitHub Enterprise broker
  needs the receiver's own address.
- **`pins.json` and `keys-cache.json` change only through `cli.UpdatePins` /
  `cli.UpdateKeyCache`**, under the config lock. A corrupt `keys-cache.json` is
  ignored with a warning and rewritten; a corrupt `pins.json` is a
  `*ConfigError` at start, and a read that fails later is a failed lookup.
- **The ingest key lookup runs before the hold, never under it.** The send
  route authenticates, reads the body, runs `Service.prepareSig` (math, then
  the lookup of `caller.Login` under a 10 s bound and the per-login lookup
  budget), then `Send` does the store work under `Service.hold`. The binding
  uses `caller.Login`, never the payload's `from`. A new entry point that
  verifies must keep that order.
- **Math failure is `invalid`; an unknown or unsupported key is `attested`.**
  A well-formed blob with a key that is not the sender's, or with a key type
  this build does not take, is never `invalid` (an old message stays
  `attested` after its sender removed the key; a newer sender's key type does
  not lose the message). The broker answers `invalid_signature` for the first
  and `unsupported_sig` for the second.
- **Under `PEERBUS_ACCEPT=signed` a final `attested` record is dropped and an
  unchecked one is a consume failure.** The final one is logged and acked like
  an `invalid` one. The unchecked one (`trust.Result.Unchecked`: the keys could
  not be fetched) is a `*client.UncheckedError`, never acked, and holds back
  its own log only (`client.Holdback`): the follower skips later records of
  that log and re-attaches after its backoff, no sooner than
  `client.DefaultHeldPause` (the key cache's failure backoff, so an outage
  does not make the broker resend the held log, with its audit rows, every few
  seconds) and never before the attach's `caught-up` (the backlog comes log by
  log, so a held log with a long backlog would otherwise starve the logs behind
  it), `pull` and the generic drain read
  the other logs with a floor that leaves the held log out
  (`Receiver.FilterHeld`).
- **A signed message is never lost.** No time or attempt bound drops a held
  record. Only a lookup failure that cannot change (`keys.ErrLookupFinal`: a key
  list of more than one page (100 keys), a 4xx that is not a rate limit, and a 401 or plain
  403 only when no token was sent) makes it final `attested`; the broker maps
  the same failure to `unknown_key`, not `unverified`. A refused token
  (`keys.ErrTokenRefused`) is not final.
- **A key setting that is no fingerprint or file is never repeated.**
  `client.ErrSSHKeySelector` is a fixed message, so a private key pasted in
  place of its path cannot reach a log. `status` and `key show` print the
  setting through `client.ShownSSHKeySelector`; strings from a broker go
  through `framing.Field` / `framing.PlainText` before a terminal sees them.
- **The cache bounds what a sender can make a lookup cost.** `keys.Cache`
  answers a miss from an entry younger than `MissRefresh` as final "not known"
  (the new-key window: 10 minutes on a client, 1 minute on the broker), starts
  a one-minute failure backoff per login (a final failure, `ErrLookupFinal`,
  is an answer and backs off for the negative TTL, 10 minutes), and the broker
  charges lookups that would ask the source to a per-login budget (10 per
  hour). Do not add a second, unbounded way to reach GitHub.
- **A client works as the login the broker names** (`whoami`, through
  `client.BrokerLogin`), not the one in the credentials file: the adapters and
  the commands that send or receive.
  A stale stored login would drop every direct message as addressed to
  somebody else, and ack it.
- **The cc adapter attaches and acks only when push is on.** Push is on only
  by `PEERBUS_PUSH` (`1`/`true`/`on`) or, with it unset, by a detected development channel
  flag (`--dangerously-load-development-channels`) naming this server in the
  entry form that matches the launch (under the plugin exactly
  `plugin:<id>`, the plugin's own `<plugin>@<marketplace>` from
  `PEERBUS_PLUGIN_ID`, which the launcher derives from Claude Code's paths:
  another marketplace is another plugin, and an unset or malformed id keeps
  push off; `server:<name>` otherwise; `--channels` never turns push on) on the
  nearest ancestor that is Claude Code, when that one is not a `-p`/`--print`
  run (`adapter.DecidePush`, decided once in
  `cmd/peerbus/adapter.go` and passed as `Config.Push`). The walk ends at the
  first Claude Code process (`isClaudeCode`: argv[0] named `claude`, or a
  `node`/`bun`/`deno` running a `claude` script or a file of the npm package)
  whether or not it is flagged, so a `claude -p` started inside a channel
  session does not inherit push from it; a channel flag on a process that is
  not recognised as Claude Code ends it with push off. Whenever detection is
  in doubt, push is off. Claude Code drops a push silently when the session
  did not load the server as a channel, and the adapter is started from
  `.mcp.json` in every such session, so the default is off. Push on: nothing is
  pushed before `notifications/initialized`, and a push counts as consumed
  only when the write to stdout succeeded. Push off: no stream is attached, no
  notification is sent (not even a notice), no `claude/channel` capability is
  declared, nothing is acked by itself, and the adapter serves `bus_drain`
  through the same `genericBus` as the generic mode, with `Receiver.Self` set
  once connected. An explicit `PEERBUS_PUSH` always beats detection; a value
  that is none of the above is exit 2. Do not change when the adapter attaches
  or acks without keeping this rule.
- **The `status --json` names are a contract of the usage skill.** The paths
  listed under "`--json` contract" in `docs/integrations/cli.md` and the `mode`
  vocabulary are read by `skills/peerbus/SKILL.md`: a rename is a skill
  change. `TestStatusJSONContract` pins them, and
  `TestSkillsNameOnlyStatusPaths` checks every path a skill or the snippet
  names against a filled report.
- **The skills pre-approve only read-only launcher calls.** Every
  `allowed-tools` rule of a skill starts with
  `sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus"` and nothing in front (a rule
  that starts with an assignment glob such as `PEERBUS_SESSION=*` also matches
  `PEERBUS_BIN=...`, which the launcher runs), names `status`, `peers`,
  `topic list`, `message get` or `verify`, and passes the session as
  `--session`. A glob also matches every flag after it, so a rule with one
  is only for a command whose flags (`cli.Commands()`) are all `--json`,
  `--all` or `--session`; any other command (`status`, which takes `--url`:
  an env token goes to any address) is approved only as an exact line. Calls
  that change state carry `PEERBUS_SESSION=<session>` in front and are never
  pre-approved. Read-only means no state on the broker and no config:
  `message get` and `verify` classify what they read, so they may ask the key
  source and rewrite `keys-cache.json` (a local cache of public keys, changed
  only through `cli.UpdateKeyCache` under the config lock), which keeps them
  pre-approvable. The skills drift test enforces it.
- **One version.** The git tag `vX.Y.Z`, `version` in `.claude-plugin/plugin.json`
  and the `ref` of the marketplace entry are the same, checked by `go run
  ./internal/claudeplugin/gen -check-tag` before the release builds, and the
  tag is pushed right away and never moved. A `0.0.0-dev` binary is "dev"
  everywhere: the launcher runs it with a note and `status` reports no problem.
- **The launcher writes nothing to stdout** (it is the adapter's MCP channel)
  and **the plugin never downloads**: `scripts/install.sh` is the only download
  the plugin offers, run by the user's skill call, and it verifies the binary
  against `checksums.txt` of the same release before installing it.
  `.claude-plugin/mcp.json` starts the same cc adapter, so the push invariant
  above covers it (a reference, not a second rule).
- **A stored token is sent only to the broker that issued it** (`cli.sameBroker`).
  `logout` revokes the stored token only and never touches `PEERBUS_TOKEN`.
- **`credentials.json` and `sessions.json` change only through
  `cli.UpdateCredentials` / `cli.UpdateBindings`**, under the lock of the
  config directory. `pending-login.json` (a device-flow login between
  `--start` and `--finish`) is written and removed without it.
- **Login reuse is handled inside the store call** that records the new holder
  (`Login`, `UpsertIdentity`, `SyncStaticTokens`): tokens, sessions, cursors
  and inbox of the former holder are deleted in the same transaction.
- **A login and its credential are one transaction** (`store.Login` for a
  login token and `store.LoginWithCode` for an OAuth authorization code, called
  by `Service.admit` alone, which takes the credential the login ends with).
  Never record an identity and create its token or code in two calls: a
  hand-over between them gives the former holder a credential of the new one.
- **Every authenticated operation runs under `Service.hold`**, and a hand-over
  (`Service.admit`) waits for all of them. The check of the token that counts
  is the one after the body was read; the one before only refuses early. A
  new entry point of the API (another transport, a new handler) authenticates
  and does its store work under a hold (one per operation; the remote MCP
  takes one per tool call), and holds nothing while it reads a request,
  writes a reply or makes a network call. A hold of the remote MCP that
  refuses the caller (`unauthorized`, `forbidden`) is kept on the `mcpBus`
  (`refused`), and the later calls of the request run nothing. When no hold
  of the request was granted before it (`held`), nothing changed and
  `serveMCP` answers the whole request with it (a `401` with the challenge,
  so a host refreshes and sends it again, or a `403`). After a granted hold,
  a member may have changed state that a retry must not repeat (a subscribe
  from the end skips what arrived meanwhile): the request is a `200`, the
  members that ran keep their replies, and the rest are in-band tool errors.
  Every change of state of a tool call runs under its hold, or that rule
  does not hold.

- **Facade tokens have the audience `/mcp`.** `/v2` refuses them
  (`unauthorized`, a message that names `/mcp`), and `/mcp` takes them and login
  tokens. Nothing else accepts one.
- **A code, a grant and its tokens are bound to the account.** They are issued
  under `admit` or a hold, exchanged and refreshed under the read side of
  `Service.holders` with the provider and subject checked in the transaction,
  and deleted on a hand-over. `RevokeTokensOf` and `RevokeTokensFor` revoke the
  grants and delete the unused codes with the tokens.
- **`grantUsable` is the one check of a grant outside the token endpoint.**
  `/mcp` (`authenticateMCP`), `recheck` and the owner of a webhook
  (`oauth:<grant>` through `ownerOf`) all call it: the facade is on, the grant
  active and unexpired, its resource the current one, the identity row held by
  the grant's account under the broker's provider, the pasted parent token
  alive, the policy admits the login. A lasting refusal is `unauthorized` and
  a policy deny `forbidden`, as for a login token, and neither revokes
  anything. A refresh checks the same conditions inside its transaction:
  `store.Refresh` (the grant live, its resource, `accountHolds`) with
  `checkAccount`, the part of `grantUsable` that needs the broker, as its
  check, and the token endpoint exists only while the facade is on. A change
  to one of them is a change to the other.
- **A rotated refresh token presented again after the 30 second grace revokes
  its grant, and a reused code revokes only after its bindings and verifier
  passed.** A request that is not the client's own (another client id, a wrong
  verifier) revokes nothing. Every refresh token carries its grant's family
  secret (`oauth_grants.family` holds its hash), so a rotated token whose row
  the bound of 10 deleted is still reuse (`prunedRefreshToken`): never bound
  the rows in a way that forgets a family.
- **The token and revoke endpoints never read the client table or the CIMD
  cache.** The code and the grant carry the client id and name, and the check is
  equality with the request's `client_id`.
- **No token, code, verifier, `state` or client-chosen string in a log, an audit
  row or an error, the client id apart.** No code wraps or prints a `url.Parse`
  or `url.ParseQuery` error of such a value, which quotes its input. Logs name
  the client id, the login and the grant id, and a redirect URI by scheme and
  host only. The client id is logged and audited although a metadata document
  client chose it (its URL, path included): the README says so.
- **The authorize page redirects only to a matched registered `redirect_uri`.**
  Before a user action it does so automatically only to a loopback one (an
  `https` one is an error page with a link), and every form POST answers a
  same-origin `303`. Nothing else in a request picks a redirect target.
- **No network call (GitHub, a CIMD fetch) under a hold.** The authorize
  handlers hold nothing while they call the provider or fetch a document, and
  the device-flow poll runs on a context a closed tab does not cancel.

- **One push sink per session, held by the hub.** A session has an attached
  stream or an active webhook, never both (`hub.streams`, `hub.webhooks`, both
  under `h.mu`). `setWebhook` ends an attached stream with `webhook_active`;
  `attach` refuses with it. `set` and `clear` are serialized per session
  (`hub.holdWebhookChange`) from the store write until the hub update, and a
  `clear` drops only the generation it deleted. So does every path that
  deletes a session (a delete, the sweeper, a hand-over): the store returns
  the webhook id it deleted with the session (`store.DeletedSession`), and
  `Service.closeSession` tells the hub under the change lock, so a set for a
  new session of the same name keeps its sink. A worker leaves a generation
  through `hub.retire` under `h.mu`, never "check the id, then clear".
- **The deliverer is bound to the webhook row's `id` and the owner's token.**
  Per record: under `s.hold(owner)` it re-reads the row by id, touches the
  session, reads the page, classifies, `handing`s the record and decrypts;
  the POST runs outside any hold; under a fresh hold and the session's
  change lock (`hub.holdWebhookChange`, so no `set` or `clear` comes between
  the check and the ack) it re-checks the id and acks only on a 2xx (all
  fences of `Ack`), then records the result by id. The lock order is the
  hold, then the change lock, then `h.mu`, and no lock is held across a POST.
  Every write after `set` names the id and changes nothing when that row is
  gone. A token that no longer works disables the webhook; an answer that
  decides nothing never does. A disable that was not stored keeps the sink
  and is tried again after a backoff: never leave a generation whose row is
  still active. A worker writes nothing after its context ended.
- **No network call under `Service.hold`.** No webhook POST, no GitHub call:
  `webhook/test` and `bus_webhook_test` load under the hold (`webhookTestPrepare`)
  and POST after it (`webhookTestPost`, `api.serveWebhookTest`); the remote MCP takes a
  hold per tool call and never one that spans a request, a body read or a reply
  write.
- **The broker runs rule 1 on its own surfaces.** A webhook delivery and the
  remote MCP are receiver surfaces, so the broker classifies
  (`trust.Classify`, no verifiers) before a record leaves: an invalid one is
  acked, logged and never POSTed or returned. What goes out carries
  `broker_check` and framed `text`, labelled as the broker's word.
- **`delivery_id` changes only with a rewind or a new session.** It is derived
  (`deliveryID` in `deliverer.go`) from the peer name, the session's creation
  time, the internal log id, seq and `placements.rewinds` (`placeCursor`
  counts every placement below the head), so a retry and a restart repeat it,
  a rewind gives a new one, and so does a session deleted and created again
  under its name (its placements went with it; the creation time differs).
  Receivers treat it as opaque.
- **The remote drain is stateless.** `bus_drain {ack?, limit?}` acks the token
  (all fences of `Ack`) and pulls one page under one hold; the token is the
  cumulative `(log, seq)` of the returned page, bound to the session's peer
  name (`login/session`), with no MAC (it can do nothing `POST /v2/ack`
  cannot), and taken up to the size of the largest page's token. Without `ack` the page comes
  again. A request in the stateless 2026-07-28 shape is answered in that shape;
  the stdio server never enables it and its `tools/list` is pinned by a golden.
- **Webhook URLs and secrets never leave the process.** They are sealed at rest
  (AAD names id, session and field), shown shortened to their owner
  (`redactURL`), named in a log by scheme and host alone (`logURL`, no path
  segment), and errors, logs and replies carry only the classified class
  (`webhook.ErrorClass`). The
  destination check runs on the address being dialed, with no proxy and no
  redirect.
- **An ID token is accepted only with `RS256`, `ES256` or `EdDSA`**, and only after
  the `iss`, `aud` (the client id and no other member), `azp`, time (60 s skew)
  and, in the code flow, nonce checks (`oidc.VerifyIDToken`). `none`, every
  `HS*` and every other algorithm are refused in the header, in a JWK and in the
  discovery document. The JWKS is refetched for an unknown `kid` at most once a
  minute. Every endpoint comes from the discovery document, whose `issuer` equals
  the configured one byte for byte; no request follows a redirect and every
  reply is size-bounded.
- **The issuer's refresh token is sealed and bound to the account.**
  `PEERBUS_OIDC_KEY` seals it (AAD: generation, provider, subject). It is written
  only by `admit`, in the transaction that records its login, and deleted on a
  hand-over, on a revocation and when the login has nothing live
  (`PruneRefresh`). The store never sees the plain token: the broker picks the
  generation and seals (`sealRefresh`). With the re-check on, a login without a
  refresh token is refused.
- **The OIDC re-check revokes only on a definitive answer.** `invalid_grant`,
  another `sub` or login, or a present claim that fails the policy or a pin
  revoke. An absent claim, an invalid token and every other answer decide
  nothing, with one exception: a groups claim that is gone
  (`RefreshResult.LacksGroups`) although an earlier re-check of the same login
  carried it (`oidc_groups_seen`, deleted with the refresh row, so a new login
  starts over) revokes as `policy_denied`. A userinfo answer that was ignored
  and a claim given in `_claim_names` never count as gone. Each verdict applies only to the account (provider and subject) and
  the refresh generation it was taken about (`store.ErrStale` means the login
  moved on and is no error).
- **The rotated refresh token of every `200` is stored unless the verdict
  revokes.** The old one may be dead at the issuer already. An `invalid_grant`
  after an unanswered refresh stalls the row and revokes nothing at once; a row
  stalled for 24 hours revokes as `recheck_stalled` and releases no name.
- **The browser login sends the browser automatically only to the CLI's checked
  loopback address and the broker's own pages.** The login is recorded only at
  `auth/browser/finish`, with the CLI's verifier and the one-time code. The
  upstream cookie is `SameSite=Lax` (the callback is a cross-site navigation),
  while the facade's cookie stays `Strict`, so the facade's continue step is a
  page with a meta refresh, never a redirect.
- **No token, code, `state`, `nonce`, verifier or client secret of the issuer in
  a log, an audit row, a page or an error**, and the issuer's `error_description`
  is never shown. No code wraps a `url.Parse` or `url.ParseQuery` error of the
  callback or of `PEERBUS_OIDC_AUTH_PARAMS`.
- **A login name from a claim is validated, never rewritten, and a name held by
  another account of the same issuer is not handed over at login**
  (`store.NameRule`, `ErrNameHeld`, `not_allowed`). It is released only by
  `token revoke --login` or an `account_changed` verdict. A holder of another
  provider or issuer is handed over as before.
- **No `admit` under a pending map's mutex.** A map marks an entry taken,
  releases its mutex, calls the issuer or `admit`, and applies the result under
  the mutex only while the entry is still what it was. The issuer is never
  called under a hold either.
- **An identity of another issuer is `unauthorized`** (`identity.ErrForeign`):
  nothing is revoked, and its webhooks are inactive (`other_issuer`), never
  disabled, so running the first issuer again brings everything back.

## Patterns and pitfalls

- **A rendered file is never edited by hand.** The rules region of
  `skills/peerbus/SKILL.md` and `docs/integrations/agents-snippet.md` come from
  `internal/framing` (and `internal/claudeplugin/agents-snippet.md.tmpl`): change
  the source and run `go generate ./...`. Skills run the launcher through
  `sh "${CLAUDE_PLUGIN_ROOT}/scripts/peerbus"` and never a bare `peerbus`, and
  the values of their frontmatter are quoted. Every frontmatter line is a
  one-line `key: value` (no indent, list, block scalar or empty value), and
  `allowed-tools` holds its rules on its own line. The skills drift test fails
  when a skill names a command, flag, tool, variable (by its exact name) or
  status path that does not exist, runs a pull that acks more than 5 messages,
  calls `bus_drain` without `{"limit": N}` (N from 1 to 5) in the same code
  span, refers to `scripts/peerbus` in another form, or breaks the frontmatter
  form; the usage skill and the snippet must each hold such a bounded call.
  The stdio `bus_drain` takes an optional `limit` (`Drainer.Drain(ctx,
  limit)`, 0 for the adapter's own bound of 500 records or 1 MiB).
- **Every command parses its flags before any side effect, and its usage
  line names every flag.** `cli.Commands()` collects the flags by running each
  command and verb with `-h` on a silent `app` (`probe`), and the verbs come
  from the usage line itself (`command.verbs`). `TestUsageNamesEveryFlag`
  fails when a flag set and its usage line differ.
- **`bin/` is gitignored and doubles as the plugin's `bin/`** under
  `claude --plugin-dir <checkout>`: `make build` there puts a dev binary on the
  Bash tool's `PATH` only. The plugin's MCP server starts through the launcher,
  which never looks there: launch Claude Code with `PEERBUS_BIN` set to the
  absolute path of `bin/peerbus`.
- **A page is bounded by records and by bytes.** `store.Unread` takes a limit
  and a byte budget (`Config.pageBytes`, 1 MiB, unexported) and always returns
  the first unread message. Only `more` says whether a client has everything;
  never treat a short page as the end. Tests make a page end early with
  `broker.WithPageBytes` / `brokertest.WithPageBytes`.
- **Deadlines live in the HTTP layer.** The read deadline of a request body is
  set in `api.ServeHTTP` before the path is looked at, and the write deadline
  in `api.writeReply` (behind `writeJSON` and the pages of the OAuth facade)
  and, for an event of a stream, in `eventWriter.send`; all
  three scale with size (`transferTimeout`). A handler adds none of its own.
  The client's stream watchdog counts every part of a line that arrives
  (`EventStream.readLine`), or a large record over a slow line looks idle.
  `Service` holds no HTTP code but its three entry points (`Handler`, `Serve`,
  `ListenAndServe`).
- **Moving a cursor and reading the stream are ordered by one lock.** Code that
  places a cursor (`subscribe`, `unsubscribe`) holds `hub.holdPlacement` from
  before the store write until `subscriptionChanged` has told the stream, or
  the stream resends records that were already acked.
- **A table that joins schema version 2 goes into `schema_added.sql`**, as
  `CREATE TABLE IF NOT EXISTS` (or `CREATE INDEX IF NOT EXISTS` on a table of
  that file), and starts empty: `store.Open` runs that file
  on every database at version 2. A change to an existing table is a
  migration and needs a schema version.
- **The authorize pages have no script and come from `html/template` only.**
  Every client-supplied value is escaped by the template (the client name in
  `<bdi>`, refused when it holds a Cc or Cf character, and also Zl, Zp, U+FFFD
  or only spaces; a body that is not valid UTF-8 is refused before it is
  decoded, because `encoding/json` would rewrite it). Pages are kept fresh by `<meta http-equiv="refresh">`, bound to the
  browser by a cookie and protected by a CSRF field, under a strict
  `Content-Security-Policy` with `form-action 'self'` on every page. The sign-in
  at the issuer is a link to `/oauth/authorize/oidc/go`, never a form: a
  browser checks every redirect that follows a form post against
  `form-action`, and the issuer may redirect on to another host before it
  answers. `oauthtest` refuses a form post whose redirects leave the origin
  (`ErrFormAction`), as a browser does.
- **A webhook set through a facade token is owned by the grant**
  (`token_hash` holds `oauth:<grant id>`, read through `ownerOf` by `WebhookSet`
  and `loadWebhooks`), so it outlives the hour of an access token. A broker
  with the facade off leaves it inactive (`inspectWebhook`, reason
  `oauth_off`), logs it and shows it so.
- **Broker tests of OAuth use `newTestBroker` with `withOAuth`**, never
  `brokertest` (an import cycle), and `internal/oauthtest` as the client.
  `brokertest.WithOAuth()` is for `internal/integration` and other packages.
  The secret scans split every captured output into the places a secret is meant
  to be (the code in the done page and the client's redirect, tokens in a
  successful token answer) and the rest, and allow the intended occurrences only.
- **A provider's flows are found with `identity.DeviceFlowOf` and
  `identity.CodeFlowOf`**, never with a type assertion: they also ask the optional
  `DeviceEnabled` and `CodeEnabled` methods, so an OIDC provider with no device endpoint is no
  `DeviceFlow`. Broker tests of the OIDC provider use `newTestBroker` with
  `withOIDC` (and `withOAuth` for the public URL), never `brokertest`;
  `brokertest.WithOIDC` is for `internal/integration` and other packages, and
  `oauthtest.Issuer` is the facade's issuer sign-in.
- **Test knobs are unexported or injected, never environment variables.**
  `broker.Config` timing fields, `Service.deliver` (`deliverTiming`: the POST
  timeout, the wait and the jitter of a webhook worker), the stream hooks
  (`streamHooks`: among them `posting`, `webhookWaits`, `webhookStored`,
  `leaving`), `broker.WithDeliveryBackoff`, `broker.WithWebhookResolver`,
  `broker.WithCIMDClient` (the fetcher of client metadata documents),
  `client.Client.CallTimeout` and `StreamIdle`, `cli.Env.Clock`,
  `cli.Env.Sleep`, `cli.Env.Executable` and `cli.Env.LookPath` (the
  binary path `mcp-config` prints), and `cli.Env.LookupIP` and the unexported
  `cli.Env.pasteTimeout` (the resolver and the bound of a `login --paste`
  delivery), the unexported `cli.Env.listen` and `cli.Env.after` (the
  loopback listener and the expiry of a `login --browser`) and
  `Service.stallLimit` (set through `withOption`). A test never waits on real
  time to get a deterministic result.
- **Test secrets are built, not written.** The secret scanner blocks a literal
  32-character secret in a test; build it with `strings.Repeat`.
- **Windows.** A config file is replaced through `renameOver`, which retries
  the rename on windows (a reader can hold the file for an instant). The `e2e`
  suite needs POSIX signals and exits 0 on windows.
- **Argument errors of an MCP tool are in-band** `isError` results, not
  JSON-RPC errors. `bus_drain` exists only for a bus that implements
  `mcp.Drainer` (the stdio drain) or `mcp.AckDrainer` (the stateless drain of
  the remote MCP, its own table entry, which wins when a bus has both); for
  any other (the cc adapter) it is an unknown tool, not an inert one.
- **The MCP server reads while a tool runs.** A `tools/call` runs on its own
  goroutine, after the calls before it, so the read loop answers `ping` and
  takes `notifications/cancelled`. `Serve` looks at its context in one place,
  next to the read, and returns without waiting for the read: closing
  `os.Stdin` does not interrupt a blocked read of a pipe.
- **Push detection reads the process tree and must stay pure.** The matcher
  (`detectPush`, `scanChannelFlags`) takes a `procReader` and is tested with a
  fake; the readers are per OS and must return the exact argument vector
  (`procread_linux.go` reads `/proc`, parsing `stat` after the last `)`;
  `procread_darwin.go` reads sysctl `kern.proc.pid` and `kern.procargs2`,
  parsed by `parseProcArgs2`, which has no build tag so its fixture tests run
  everywhere; windows and the other unixes have none, so push is off there
  unless forced). Never rebuild argv from `ps` output: it joins the
  arguments, and a prompt that holds the flag would read as the flag. Any
  read error means "not detected", never a failed start; the log line says
  why and never prints a command line. A test never leaves the push mode to
  the process tree: the in-process tests set `Config.Push`, `cmd/peerbus`
  tests and the `e2e` suite set `PEERBUS_PUSH`, and the e2e detection cases
  run the adapter under `e2e/testdata/chainhelper`, built as `claude` so that
  it is recognised as Claude Code and ends the walk (a hard link named
  `launcher` plays a wrapper that is looked through); its own argv carries
  the options a case wants found.
- **An adapter is not connected when `initialize` is answered.** The mode
  reaches the broker next to serving MCP. A test that needs the session to
  exist calls a tool first (`bus_peers` waits for the connection); the test
  hosts have a `connect` helper for that.
- **A test of "ends on its context" must reach the blocked read first.**
  Cancel only after a round trip has shown the server is up, with a stdin
  that is not a Closer, or the test passes on an early return.

## Testing conventions

- The launcher and the install script are tested from Go in the unit suite
  (`internal/claudeplugin`, with a fake release server on loopback and fake
  binaries), and against a real adapter in the e2e plugin cases
  (`e2e/plugin_test.go`). A script change keeps `sh -n` clean and works with
  BSD and GNU tools.
- Table-driven tests; every package has tests; all must pass including
  `go test -race ./...` before a change lands.
- Broker-facing tests use `internal/brokertest` (a real broker, a SQLite file
  in a temp dir, a clock the test moves), `githubfake` for the GitHub
  provider and `identity/oidcfake` (a fake issuer on a clock of its own,
  `WithClock`) for the OIDC provider. Its probes read the state of a session the way the API reports it
  (`Cursor`, `Unread`, `Attached`, and `WaitCursor`, `WaitDrained`,
  `WaitAttached`), and `brokertest.Clock` is the hand-moved clock for anything
  else. The tests of `internal/broker` and `internal/store` keep helpers of
  their own, because `brokertest` imports both packages.
- The `--adapter` mode registry (`internal/adapter/mode.go`) is a **package
  global**. A test that `Register`s a mode restores state with
  `unregisterMode(name)` in `t.Cleanup`.
- No `time.Sleep` as synchronisation; every test that waits has a timeout. A
  test that has no channel to wait on polls with `brokertest.Eventually`,
  never with a loop of its own.
- MCP hosts in tests are `internal/mcptest` (handshake in two steps, every
  wait bounded, a write to a server that has ended fails instead of hanging).
- OAuth clients in tests are `internal/oauthtest` (every wait bounded by
  `Client.Timeout`; it drives the authorize pages as a browser does and
  checks `state` and `iss`). Its errors never hold a code or a token.
- The real-binary suite is `e2e/` behind `-tags e2e` (`make e2e`). With
  `-race` its `TestMain` builds the binary with the race detector too.
- A test must be able to fail: when you fix or add one for a behaviour, break
  the behaviour once and see the test fail.
- A fake that blocks (a resolver that waits for its context) also gives up
  on a deadline of its own with a distinct error, so a lost bound fails the
  test instead of hanging the package.
- The `ssh-keygen` interop tests (`internal/sshsig/interop_test.go`) skip
  when `ssh-keygen` is not on `PATH` and on windows.
  `TestSpecificationPrintsTheVector` pins the test vector of
  `docs/wire-protocol.md` section 4.2: a change to the format updates both.
  Key material is generated in the test or built from a `bytes.Repeat` seed;
  FIDO signatures are built by hand (`skBlob`). The e2e suite serves an
  in-test ssh-agent (`agent.ServeAgent`) on a unix socket under
  `os.MkdirTemp("", "pb")`.
- Key caches run on the clock of the test: the broker's
  (`brokertest`), and a client's through `cli.Dial`'s clock (`cli.Env.Clock`).
  A held log is read again after `client.DefaultHeldPause` (a real minute);
  tests shorten it with `Follower.HeldPause` / `adapter.Config.HeldPause`.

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
