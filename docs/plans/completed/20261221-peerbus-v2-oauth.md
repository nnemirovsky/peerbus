# peerbus v2, plan 5 of 6: the MCP OAuth facade

## Overview

Plans 1-4 (merged) give the broker a remote MCP at `POST /mcp` that takes a bearer token: a login token from `peerbus login` or a static token, pasted by hand into the host's config. An MCP host that speaks OAuth (Claude Code, the MCP SDKs, the Inspector) cannot sign in by itself: it gets a bare `401` and stops. This plan puts an OAuth 2.1 authorization server in front of `/mcp`, built on the identity providers the broker already has:

- **Discovery from a 401.** With OAuth on, a `401` at `/mcp` carries `WWW-Authenticate: Bearer resource_metadata="…"`, the broker serves protected resource metadata (RFC 9728) and authorization server metadata (RFC 8414), and a host finds everything else from there.
- **Client registration two ways.** Client ID Metadata Documents (the 2026-07-28 revision's preferred way, a SHOULD in both revisions) and Dynamic Client Registration (RFC 7591: deprecated in 2026-07-28 but kept for at least twelve months, a MAY in 2025-11-25, and what the 2025 clients use). Public clients only, PKCE S256 only.
- **Upstream sign-in is the GitHub device flow.** The broker's own authorize page (server-rendered, no JavaScript) shows the client that asks and where the sign-in returns to, starts the existing provider's device flow, shows the user code and the github.com link, waits for the approval, applies the access policy and sends the browser to the client's `redirect_uri` with the code. No GitHub client secret, no GitHub callback URL. A static-provider broker offers the token paste alone.
- **Three paste fallbacks.** (a) The final redirect URL is shown as copyable text next to the automatic redirect, for a browser on another machine. (b) The page takes a pasted peerbus login token (the `token` field of `credentials.json`, `PEERBUS_TOKEN`, or a static token) instead of a GitHub sign-in. (c) `peerbus login --paste` reads one line: a token is stored as `--token-stdin` stores it, and a final redirect URL is delivered to the MCP client waiting on this machine's loopback.
- **Facade tokens.** 1-hour access tokens and rotating refresh tokens, bound to the identity (the account), the client and the resource `<public URL>/mcp`, stored hashed. A grant lives as long as its current refresh token (30 days from the last rotation). A rotated refresh token presented again more than 30 seconds after its rotation revokes its whole family. Grants end with the client's revocation, the logout of the login token they were pasted from, `peerbus token revoke`, the GitHub re-check and a hand-over, and they are refused while the policy denies the login or the broker runs another provider, as login tokens are. `/mcp` takes a facade access token or a login token; `/v2` refuses facade tokens (their audience is `/mcp`).
- **Headless stays on bearer tokens.** `peerbus login --start/--finish` or a static token, then the `Authorization` header that `peerbus mcp-config remote` prints. No new grant type.

This is plan 5 of 6. It branches from `main` (branch `peerbus-v2-oauth`). Plan 6 (an OIDC provider) comes later; nothing here serves OpenID Connect discovery or ID tokens. The `/v2` wire protocol is unchanged except the refusal of facade tokens.

## Context (from discovery)

### The specifications (read 2026-12-21)

- https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization and https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices
- https://modelcontextprotocol.io/specification/2026-07-28/ (landing), https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization, https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration, https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery, https://modelcontextprotocol.io/specification/2026-07-28/changelog
- https://code.claude.com/docs/en/mcp (Claude Code as an MCP OAuth client), and `claude mcp --help`, `claude mcp login --help`, `claude mcp add --help` of Claude Code 2.1.346 on the development machine.
- ⚠️ Not fetched directly: the RFCs (6749, 7009, 7591, 8252, 8414, 8707, 9207, 9700, 9728), the OAuth 2.1 draft and the CIMD draft. The shapes below follow the MCP pages' text and examples and the RFC sections they cite; Task 1 reads the sections it implements (RFC 8252 section 7.3, RFC 8414 section 2, RFC 9728 sections 2-3 and 5.1, RFC 7591 sections 2-3, RFC 7009 section 2, RFC 9207 section 2, RFC 6749 sections 4.1 and 5.2, RFC 9700 section 4.11, OAuth 2.1 sections 4.1.1, 4.1.3, 7.12 and 10.2, the CIMD draft's `client_id` rules) and corrects this plan where it differs.
- ⚠️ The OAuth part of the Claude Code page was read through a summary, not verbatim. The hand checks of Task 14 confirm each Claude Code fact below and correct the guide where it differs.
- ➕ Task 14 (2026-12-22) did not run Claude Code (out of scope for that run: nothing was written to its configuration). It re-read the OAuth part of https://code.claude.com/docs/en/mcp quoted verbatim and corrected "Claude Code as an OAuth client" below from it. Each fact there comes from the documentation only and stays ⚠️ unverified until the Post-Completion hand check runs.
- ⚠️ Not verified here: whether Chromium and WebKit apply CSP `form-action` to the redirects that follow a form submission (reported for both), what port Claude Code registers and whether it reuses a stored client id with a new port, and what Claude Code does when the broker no longer knows its client id. The design below is right either way (a same-origin hop after every POST, port-agnostic loopback matching, a recovery hint on the unknown-client page), and Task 14 records each.
  - ➕ Task 14: headless Chromium (Playwright 1.66, Chromium build 1248) logged no CSP violation and no console message on any step of the pages, and every form POST was answered by a same-origin `303` (`Sec-Fetch-Site: same-origin` on the GET that followed). This settles nothing about `form-action` on cross-origin redirects, because the design sends none. WebKit was not run. The Claude Code questions stay open: they moved to Post-Completion.

What both MCP revisions require of this broker (the broker speaks 2025-03-26 to 2025-11-25 and 2026-07-28 at one endpoint, so the facade meets both; the 2026-07-28 changes are marked):

- **Protected resource metadata (RFC 9728).** The server MUST implement one of: the `resource_metadata` parameter of `WWW-Authenticate` on a `401`, or a well-known URI (path form `/.well-known/oauth-protected-resource/<path>` first, then the root form). Clients MUST use `resource_metadata` when present. The document MUST hold `authorization_servers` with at least one entry. A client that took the document from `resource_metadata` MUST NOT use it when its `resource` differs from the URL it requested (RFC 9728 section 3.3). Example: `WWW-Authenticate: Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource", scope="files:read"`. The server SHOULD put a `scope` in the challenge; a client without one uses all of `scopes_supported`, or sends no scope when that is undefined. Invalid or expired tokens MUST get a `401`. Insufficient scope SHOULD be `403` with `error="insufficient_scope"`. Servers SHOULD NOT name `offline_access` in the challenge or in `scopes_supported` (2026-07-28).
- **Authorization server metadata.** The AS MUST serve RFC 8414 or OpenID Connect discovery; clients MUST try both. For an issuer with a path (`https://auth.example.com/tenant1`) the order is `/.well-known/oauth-authorization-server/tenant1`, `/.well-known/openid-configuration/tenant1`, `/tenant1/.well-known/openid-configuration`; without a path `/.well-known/oauth-authorization-server`, then `/.well-known/openid-configuration`. The document's `issuer` MUST equal the issuer the URL was built from, or the client MUST NOT use it (2026-07-28 text).
- **Client registration.** Client priority: pre-registered, then CIMD when the AS sets `client_id_metadata_document_supported: true`, then DCR when `registration_endpoint` is present, then ask the user. CIMD: the `client_id` is an `https` URL with a path; the document MUST hold `client_id` (equal to its URL exactly), `client_name` and `redirect_uris`; the AS SHOULD fetch it, MUST check that `client_id` equals the URL, MUST check the redirect URIs of a request against the document, MUST check the structure, SHOULD cache by the HTTP cache headers. CIMD cannot stop a `localhost` impersonation: the AS SHOULD warn about localhost-only redirect URIs and MUST show the redirect URI's host name during authorization. DCR is deprecated in 2026-07-28 (kept for at least twelve months), MAY in both; 2026-07-28 clients MUST send `application_type` (`native` for localhost redirects).
- **PKCE.** Clients MUST use `S256`. A missing `code_challenge_methods_supported` means "no PKCE", and clients MUST then refuse to go on.
- **Resource indicators (RFC 8707).** Clients MUST send `resource` in the authorization and the token request, the canonical URI of the MCP server (lowercase scheme and host, no fragment, no trailing slash unless significant; implementations SHOULD accept an upper-case scheme and host). Servers MUST check that a token was issued for them as audience and MUST NOT accept or pass on any other token.
- **Tokens.** `Authorization: Bearer` on every request, never in the query string. Refresh tokens MUST be rotated for public clients (2025-11-25). Access tokens SHOULD be short-lived.
- **Redirects.** Redirect URIs MUST be `localhost` or `https`, matched exactly against the registered ones (the best-practice page: exact string match, no patterns), except that the port of a loopback redirect URI is chosen at request time (RFC 8252 section 7.3, OAuth 2.1 section 8.4.2: the AS MUST allow any port for loopback IP redirect URIs). The AS MUST take precautions against open redirection and SHOULD redirect automatically only to a URI it trusts (RFC 9700 section 4.11.2: a dynamically registered URI earns no trust by its registration). Clients SHOULD use and check `state`.
- **`iss` (RFC 9207, 2026-07-28).** The AS SHOULD put `iss` in every authorization response, error ones included, and then MUST advertise `authorization_response_iss_parameter_supported: true`. A client MUST compare a present `iss` with the issuer (plain string comparison) before it redeems the code. 2025-11-25 does not mention it; sending it does not hurt a 2025 client.
- **Consent.** A server that signs users in through a third-party AS with one static client id MUST get the user's consent for each dynamically registered client, on a page that names the client, shows the registered `redirect_uri` and the third-party scopes requested, and has CSRF protection (the confused-deputy rule). The broker is that case (one GitHub OAuth app for every MCP client), so its authorize page is that consent, shown every time.
- **Other.** All AS endpoints MUST be served over HTTPS (the broker leaves TLS to its proxy; loopback http is for development). MCP servers MUST NOT use sessions for authentication. 2026-07-28 clients MUST key stored credentials by the issuer and re-register when it changes.

### Claude Code as an OAuth client

⚠️ Every fact in this section is taken from the Claude Code documentation (https://code.claude.com/docs/en/mcp, re-read verbatim in Task 14) and `claude mcp ... --help`, not from a run against this broker. The Post-Completion hand check confirms them.

- Sign-in starts from `/mcp` (Authenticate) or `claude mcp login <name>`. `claude mcp login` detects when no local browser is available (an SSH session, Linux without a display server) and prints the authorization URL; `--no-browser` forces that (`claude mcp login <name> --no-browser`). The user opens the URL elsewhere and pastes the full redirect URL from the browser's address bar back at the prompt, which needs an interactive terminal (`ssh -t`). After a browser sign-in whose redirect fails with a connection error, Claude Code also takes the full callback URL at a prompt. So Claude Code needs no help with fallback (a): it has its own paste prompt. It takes no bare code.
- Redirect URI: `http://localhost:<port>/callback`, the port random unless `--callback-port` (or `oauth.callbackPort` in the `.mcp.json` entry, `claude mcp add-json`) fixes it (2.1.229 sent `http://127.0.0.1:<port>/callback`; 2.1.231 restored `localhost`). It supports DCR, CIMD ("discovers these automatically") and a pre-configured `--client-id` (public client without `--client-secret`). Whether a later sign-in reuses the stored DCR client id with a new random port, and whether it registers again when the broker no longer knows that id, is still not documented: the port-agnostic loopback match and the recovery hint of the unknown-client page cover both answers, and the Post-Completion hand check records them. `claude mcp remove` deletes the stored tokens and the client registration.
- Tokens are stored by Claude Code and refreshed on a `401` (refresh, reconnect, retry once; the server is flagged in `/mcp` only if the retry fails too). A stored login without a refresh token connects once without a token instead (the broker always issues one). `claude mcp logout <name>` clears the stored credentials and, by the documentation, revokes the tokens at an authorization server that supports revocation ("run `claude mcp logout <name>` in your shell before `claude mcp remove <name>`"); removing a server does not revoke. "Clear authentication" in `/mcp` is documented as revoking access too. The broker's `/oauth/revoke` is in its metadata, so a logout should reach it: the hand check watches for it.
- `claude -p` and the Agent SDK cannot run the OAuth flow; a sign-in from an interactive session (or `claude mcp login`) comes first.
- A configured `Authorization` header that the server refuses is a failed connection, with no fallback to OAuth; other headers (`X-Peerbus-Session`) are sent alongside OAuth.
- Discovery: the documentation says Claude Code checks RFC 9728 metadata at `/.well-known/oauth-protected-resource`, then RFC 8414 at `/.well-known/oauth-authorization-server`, and that a server whose `WWW-Authenticate` names its authorization server gets the same discovery; it does not say that the `resource_metadata` of the challenge wins over the well-known path. The broker answers both a root mount's path form and the challenge, so a root mount works either way; the guide now recommends forwarding the root-form PRM path on a prefix mount. `oauth.authServerMetadataUrl` (https only) bypasses discovery. It treats `401` and `403` as "needs authentication". Without `oauth.scopes` it does not request the whole `scopes_supported` list, and it adds `offline_access` only when the metadata advertises it (the broker does not). Under its v2 runtime it sends tokens only to https token endpoints or `localhost`, `*.localhost`, `127.0.0.1`, `::1`, so a broker on `http://127.0.0.1` works for the hand checks, and it fails a sign-in whose authorization response names an unexpected issuer (RFC 9207 `iss`).

### The code this builds on

- `internal/identity`: `Provider` (`Name`, `Allowed`), `DeviceFlow` (`Start(ctx) (DeviceStart, error)`, `Poll(ctx, handle) (Identity, pending, error)` with `ErrUnknownHandle`, `ErrNotAllowed`), the `GitHub` provider (pending device logins in memory, polls throttled by `nextPoll`; `Start` asks for `read:org` only when the policy allows an org; `Poll` deletes the handle once GitHub hands out a token and then runs `identify` outside its lock, so a second `Poll` of that handle meanwhile answers `ErrUnknownHandle`; `Allowed` is `Policy.Check`, which asks nobody and accepts the org recorded in `Via`), `Static`, `Policy`, `HashToken`. `githubfake` (`Approve(userCode, login)`, `Deny`, `Expire`, `SetInterval`, `AddUser`, `RemoveFromOrg`, `Rename`).
- `internal/broker/auth.go`: `Authenticate` (hash, `LookupToken`, revoked, expired, identity row, provider name (another provider: `401`, nothing revoked), `provider.Allowed` (a deny: `403`, nothing revoked)), `hold` (read side of `Service.holders` plus `recheck`), `admit` (token made outside, `holders.Lock`, `store.Login` = identity, hand-over and token in one transaction, then the hand-over's audit and stream ends), `DeviceStart` (the 30-per-minute `deviceStarts` limiter), `DevicePoll`, `Logout` (refuses a static token; audits `token_revoke` with reason `logout`). `Caller{Login, TokenHash}` (`service.go`).
- `internal/broker/http.go`: the `routes` map of exact paths; `ServeHTTP` checks path, method, content type, token, body size, body syntax, then the operation; `writeError` puts `WWW-Authenticate: Bearer` on every `401`; `noStore`; `bearerToken`; `openBodyLimit` (4 KiB) for operations without a token.
- `internal/broker/mcp.go`: `serveMCP` checks method, `Origin`, the token (`Authenticate`) before the body, then `mcp.Core.HandleHTTP` with an `mcpBus` per request. The session comes from `X-Peerbus-Session` or the query parameter `session` (`wire.MCPSessionParam`).
- `internal/broker/deliverer.go`, `webhook.go`: a webhook is bound to its row id and the owner's token: `WebhookSet` stores the caller's `TokenHash` in the row, `loadWebhooks` (at start) rebuilds the owner as `Caller{Login, TokenHash}` from the row, and the worker `hold`s that owner for every step; `worker.lost` disables the webhook on a `401` or a `403` of the owner.
- `internal/broker/sweeper.go`: `Sweep(now)` (retention, `PruneTokens`), `recheckMembership` (`RevokeTokensOf` per identity the provider says to revoke, audit reason `left_org`; the identity row stays), `RunBackground`.
- `internal/broker/audit.go`: event structs with `kind()`, `auditEvent`, `recordHandover`, reasons `logout`, `subject_changed`, `provider_changed`, `left_org`. `peerbus token revoke` writes no audit row (single writer).
- `internal/broker/ratelimit.go`: `bucket.take(now) (ok, retryAfter)`, `rateLimiter.allow`/`refund` (keyed buckets, full ones evicted once per window), the per-session send limiter.
- `internal/broker/config.go`: `Env*` names, `LoadConfig`, `ParseSwitch`, `PEERBUS_MCP` (`1/true/on`, `0/false/off`, any case) into `Config.DisableMCP` (the zero value serves it), `PEERBUS_MCP_ALLOWED_ORIGINS`, `GitHubAllowedOrgs`; `service.go` options such as `WithWebhookResolver`.
- `internal/broker/testutil_test.go`: every test of `internal/broker` is `package broker`, and `brokertest` imports `broker`, so these tests cannot use `brokertest`; they have `newTestBroker` with `brokerOption`s (`withStatic`, `withGitHub`, `withConfig`, `withOption`, …), `testClock`, `logCapture`, `assertNoSecret`. `newTestBroker` builds the service and then `httptest.NewServer`. `brokertest.start` likewise calls `broker.NewService` before `net.Listen`.
- `internal/store`: `tokens` (hash, login, label, created, expires, revoked), `identities` (login, provider, subject, via, …), `Login`, `UpsertIdentity`, `handOver` (deletes tokens, sessions, identity row), `RevokeToken`, `RevokeTokensFor` (operator, skips static), `RevokeTokensOf` (checks provider and subject in the transaction), `PruneTokens`, `SyncStaticTokens` (deletes a static token taken out of the configuration); `schema_added.sql` for tables that join version 2 (its header allows only `CREATE TABLE IF NOT EXISTS`).
- `internal/framing`: `PlainText` and `Field` replace C0, C1 and DEL and normalise line breaks; bidi and other format characters (Cf, such as U+202E and U+2066-U+2069) pass through. Neither is a defence for a consent page.
- `internal/webhook/dial.go`, `policy.go`: `Client` (no proxy, no redirect, the dialed address checked by `Policy.AllowAddr`, which refuses non-public addresses unless a CIDR allows them), `Resolver`.
- `internal/cli/auth.go`: `peerbus login [--url URL] [--token-stdin | --start [--json] | --finish [--wait D]] [--github-api-url URL]`; `--token-stdin` reads the whole of stdin (to EOF, at most 4096 bytes) and stores it after `whoami`; `saveLogin` prints the broker address and the login, never the token: no command prints a token. `internal/cli/mcpconfig.go`: `mcp-config claude|codex|stdio|remote [--session NAME] [--name NAME]`; `remote` prints `type: http`, the `url` from `client.Endpoint`, `Authorization: Bearer ${PEERBUS_TOKEN}` and `X-Peerbus-Session`.
- `cmd/peerbus/token.go`: `peerbus token list|revoke --login LOGIN [--db PATH]` on the store directly.
- `internal/integration`: `remote_drivers_test.go` (the remote MCP factories), `parity_test.go` (`matrixReceivers`, `matrixSenders`, the unsigned-only skip and the `brokerChecked` choice, both by factory name), `push_scenarios_test.go` (remote scenarios that list their factories), `scenarios_test.go` (fixtures that move the clock by hours, for example 25 h in the retention scenario).
- `skills/peerbus-setup/SKILL.md` section 9 "Remote MCP" describes the bearer-token setup (and where the token is: the `token` field of `credentials.json`, or the static token) and is drift-checked by `go test ./cmd/peerbus/` (every command, flag and `PEERBUS_*` variable it names must exist).
- `deploy/compose.yml` lists broker variables (it names `PEERBUS_MCP_ALLOWED_ORIGINS`).

## Development Approach

- **testing approach**: Regular (code first, then tests in the same task)
- **Validation cadence:** per task `go build ./...`, `go vet -tags e2e ./...` and `go test -race -count=1` on the touched packages (the task's last box names the command); per chunk the full gate: `gofumpt -l .`, `go vet -tags e2e ./...`, `GOTOOLCHAIN=go1.26.0 golangci-lint run ./...`, `go test -race -count=1 ./...`, `make e2e`, `make cross`. Chunks: **A** = tasks 1-4 (protocol pieces, store, configuration and discovery, registration), **B** = tasks 5-10 (the authorize page, the client harness, the sign-in, the token endpoint, facade tokens at `/mcp`, revocation and the whole flow), **C** = tasks 11-14 (CLI, parity and e2e, documentation, acceptance); Task 15, the final documentation pass, follows the chunk C gate. Keep the CI coverage floor of 85% (the total is about 94%).
- One commit per task with the subject on its `Commit:` line. No `Co-Authored-By`, no `Signed-off-by`, never override the git identity, never `git add -f`.
- Public repo rule: neutral names only (`alice`, `bob`, `example-org`, `broker.example`, `client.example`), `<checkout>` for the repository's local path, no home paths in the plan, docs or recorded check results. The private design brief is context only and is not copied into the repo.
- Follow `CLAUDE.md`'s invariants, in particular: every authenticated operation under a hold; no network call (the device flow, a CIMD fetch) under a hold; a login and what it ends with in one transaction (`Service.admit` alone records a login); an identity is the account (decisions taken about an account are applied only while its row still has that provider and subject); the single audit writer; test knobs injected, never environment variables; test secrets built, not written.
- **CRITICAL: update this plan file when scope changes during implementation**

## Testing Strategy

- **Unit tests** for every new function, table-driven, success and error paths: redirect URI validation and matching (RFC 8252 loopback ports), PKCE, resource canonicalization, request parsing of each endpoint, metadata documents (golden), the CIMD document rules and the in-memory document cache, the store calls (each transaction's checks, the hand-over and revocation paths, the bounds on rotated rows, eviction, pruning), the pending-authorization map (bounds, expiry, the in-flight poll), the page renderer (escaping of every client-supplied value, `<bdi>`), the rate limits.
- **Broker tests** (`package broker`) use `newTestBroker` with a new `withOAuth(publicURL string)` option (an empty URL means the test server's own address: the option makes `newTestBroker` create an unstarted `httptest` server, take its listener's address as `PublicURL`, build the service, then start it). They never import `brokertest` (an import cycle). `brokertest.WithOAuth()` is for `internal/integration` and the other packages outside `broker`.
- **The device flow** runs against `githubfake` (`Approve`, `Deny`, `Expire`, `RemoveFromOrg`, `Rename`), through the authorize page's endpoints.
- **`internal/oauthtest`**, an OAuth client in Go (Task 6, right after the pages exist): from a `401` at `/mcp` it discovers the metadata, registers (DCR, or CIMD from a loopback document server), runs the authorize page with a cookie jar, PKCE and `state`, takes the device approval or the token paste through a callback, exchanges the code, calls `/mcp`, refreshes, revokes, and offers the misuse steps (reuse a rotated refresh token, reuse a code, wrong verifier, wrong resource, wrong redirect URI, no `redirect_uri`). It imports `oauth` and `wire` only, so the broker tests (Tasks 7-10), the integration tests and the e2e suite all use it.
- **Whole flow**: `internal/integration/oauth_flow_test.go` (Task 10) against `brokertest` with `WithOAuth`.
- **Parity**: the remote MCP drivers of `internal/integration` gain variants whose token comes from the facade and that refresh on `401 invalid_token` as a real host does, so every remote scenario runs on a facade token too, clock jumps included.
- **e2e**: the real binary with `PEERBUS_PUBLIC_URL`, the static provider (token paste) and the GitHub provider against `githubfake` (device approval), driven by `oauthtest`; `peerbus login --paste` delivering a redirect URL to a waiting loopback listener; `mcp-config remote --oauth`.
- **Secret scans.** The scans of Tasks 7-10 split every captured output into the places a secret is meant to be and the rest: the code may appear only in the done page (meta refresh, link, read-only field) and the redirect the client receives; tokens only in the body of a successful token answer. The test asserts those occurrences separately and scans every other page, answer, error, log line and audit row for the code, the tokens, the verifier and a pasted token.
- **Hand checks** in the acceptance task: the authorize pages in headless Chromium (Playwright), a real third-party OAuth client and Claude Code (`claude mcp login --no-browser` under `tmux`) against a local broker; a real GitHub device flow is a Post-Completion item.

## Progress Tracking

- mark completed items with `[x]` immediately when done
- add newly discovered tasks with ➕ prefix, blockers with ⚠️ prefix
- keep this plan in sync with the work

## Solution Overview

1. **One public base URL names everything.** `PEERBUS_PUBLIC_URL` (for example `https://broker.example`, or `https://broker.example/peerbus` behind a proxy that strips the prefix) is the issuer; the resource is `<public URL>/mcp`; the endpoints are under `<public URL>/oauth/`. The broker never derives a URL from `Host` or `X-Forwarded-*` headers: a client controls those, and the issuer and the audience must not move with them. The facade is on exactly when the public URL is set and the remote MCP is on; there is no separate switch.
2. **The protocol pieces are a pure package.** `internal/oauth` holds the parsers and checks (redirect URIs, PKCE, resource, scope, client names, the requests of each endpoint), the metadata documents, the error shapes, the CIMD document rules and the authorize page templates. It does no I/O and holds no state; the broker wires it to the store, the provider and the network.
3. **Registered clients, codes, grants and tokens live in SQLite, hashed; pending authorizations and CIMD documents live in memory.** A pending authorization is tied to a device-flow handle the provider keeps in memory and dies with a restart anyway, and it holds the plain code for the 5 minutes the done page may be shown again. A CIMD document is a cache of something public: a restart fetches it again. Codes, grants and tokens are stored as SHA-256 hashes and are deleted with the login on a hand-over.
4. **A sign-in records the login and its code in one transaction.** The device-flow path goes through `Service.admit`, which now takes the credential the login ends with: a login token (as today) or a facade code. The paste path issues the code under the pasted token's hold, for the identity behind it. The code exchange and every refresh check, in their transaction, that the login is still held by the account (provider and subject) the code or grant was issued to, and run under the read side of `Service.holders`, so a hand-over waits for them.
5. **A grant is the refresh family.** The code exchange creates a grant (client id and name, identity, resource, the pasted parent token if any) with one access token and one refresh token. A refresh rotates the refresh token, adds an access token and moves the grant's expiry with the new refresh token. A rotated refresh token presented again after a 30-second grace revokes the grant. Revoking a grant ends every token of it, and a webhook set through one of its access tokens. The token and revoke endpoints never read the client table: the code and the grant carry the client id and name.
6. **One check decides whether a grant may be used.** `grantUsable` (the facade is on, the grant active and unexpired, its resource the current `<public URL>/mcp`, the identity row held by the grant's account under the broker's provider, the parent token alive, the policy) runs for an access token at `/mcp`, at every `hold` of a facade caller, at a refresh and for a webhook owned by a grant, before and after a restart.
7. **`/mcp` takes two kinds of token, `/v2` one.** `/mcp` authenticates a login token as today or a facade access token. `/v2` answers a facade token `unauthorized` with a message that names `/mcp`.
8. **The authorize page is the consent, every time.** It names the client (as it calls itself, labelled unverified for DCR, with the publishing host for CIMD), shows the full redirect URI and warns when it is a loopback address, says what GitHub will be asked for, and offers "Sign in with GitHub" (a GitHub broker) and "Use a peerbus token". It is server-rendered HTML with no script, kept fresh by `<meta http-equiv="refresh">`, bound to the browser by a cookie and protected by a CSRF field, under a strict `Content-Security-Policy`. Every form POST answers a same-origin `303`; only a GET page sends the browser to the client.
9. **No automatic redirect to an untrusted URI.** Before the user has acted on the page, the broker redirects an error automatically only to a loopback redirect URI; an `https` one gets an error page with a link. After a user action (a sign-in, cancel, the return button) the broker sends the browser to the matched redirect URI.
10. **Revocation follows the login token's paths.** The client revokes through `/oauth/revoke` (RFC 7009); a `logout` of a login token revokes the grants pasted from it; `peerbus token revoke` revokes the login's grants and codes; the re-check revokes the grants and unused codes of the account it judged; a hand-over deletes them; a denied login or another provider is refused on every use and works again when that is lifted, as a login token does.
11. **Headless is unchanged.** `peerbus login --start/--finish` or a static token, and `mcp-config remote` with the `Authorization` header. `mcp-config remote --oauth` prints the entry without it, for a host that signs in by itself.

## Technical Details

### Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `PEERBUS_PUBLIC_URL` | unset | the broker's external base URL: an absolute `https` URL, or `http` with a loopback host (`127.0.0.1`, `[::1]`, `localhost`) for development; no query, no fragment, no user info; path segments plain (none empty, `.` or `..`; no space, control or non-ASCII byte, `%` or `;`: `net/http` drops a `;` from a cookie's `Path`, and the sign-in cookie's path is under the public URL); a trailing slash is dropped; scheme and host lowercased, a default port dropped. It is the OAuth issuer, `<it>/mcp` the resource. Set, it turns the facade on (with the remote MCP on). Anything else is fatal at start |
| `PEERBUS_OAUTH_CIMD` | on | `1`/`true`/`on` or `0`/`false`/`off` in any case, anything else fatal (`ParseSwitch`, as `PEERBUS_MCP`); `off` makes the broker refuse URL client ids and advertise `client_id_metadata_document_supported: false`, for an operator who allows the broker no outbound request but GitHub's |

`Config` gains `PublicURL string` and `DisableOAuthCIMD bool` (the zero value serves CIMD, as `DisableMCP`). The facade is on when `PublicURL` is set and `DisableMCP` is false; a public URL with `PEERBUS_MCP=off` is not fatal: the facade is off and `serve` says why. `serve` logs at start `oauth on` with the issuer, or `oauth off` with the reason (no public URL, the remote MCP off). There is no `PEERBUS_OAUTH`: in this plan the public URL serves nothing but the facade, so setting it is the switch; plan 6 adds one if it needs the URL without the facade. `GET /v2/info` is unchanged: no client in this plan would read an OAuth member.

The issuer is stable: a 2026-07-28 client keys its credentials by it, so a changed `PEERBUS_PUBLIC_URL` means every client signs in again. The grants of the old resource fail `grantUsable` (their resource is not the current one): refused at `/mcp` and at a refresh, and a webhook owned by one is disabled by its worker; they expire with their refresh tokens and are pruned. A broker started without the public URL refuses every facade token (the facade is off) and leaves the webhooks owned by grants inactive (below).

Fixed constants (in `internal/broker`, overridable only by unexported test options):

| Constant | Value |
| --- | --- |
| access token lifetime | 1 hour; a refresh leaves the earlier access tokens live to their own expiry |
| refresh token lifetime | 30 days from its issue |
| grant expiry | the expiry of its current refresh token (each rotation moves it to now + 30 days), never later than `PEERBUS_TOKEN_TTL` after its creation when that is set |
| refresh reuse grace | 30 seconds after a rotation: the rotated token presented again is `invalid_grant` and revokes nothing |
| rows kept per grant | the newest 10 rotated refresh tokens and the newest 10 live access tokens; a refresh deletes the older ones in its transaction. A deleted rotated refresh token is still known by its family secret, so its reuse still revokes the grant |
| code lifetime | 5 minutes |
| pending authorization lifetime | 15 minutes; a GitHub start extends it to the device code's expiry, at most 30 minutes after creation |
| live grants per login | 50; the 51st revokes the oldest (reason `superseded`) |
| registered (DCR) clients | 1000; at the cap a registration evicts the least recently used client with no live code or grant |
| cached CIMD documents | 256, in memory, least recently used evicted |
| pending authorizations | 1000 |
| redirect URIs per client | 16, each at most 512 bytes |
| `client_name` | 1 to 100 characters; no character of category Cc, Cf, Zl or Zp (controls, line and paragraph separators, bidi and other format characters), no U+FFFD, not only spaces |
| `state` | at most 1024 bytes, passed through unchanged |
| CIMD document | at most 16 KiB, fetched in at most 5 s, fresh for 5 minutes to 24 hours (from `Cache-Control: max-age`, default 1 hour, `no-store` 5 minutes) |
| DCR client retention | never exchanged a code: 24 hours after registration; otherwise no live code or grant and not used for 365 days |
| poll of the device flow | at most 30 s, on a context that a closed tab does not cancel |
| bodies | `/oauth/register` 16 KiB; `/oauth/token`, `/oauth/revoke` and the page forms 8 KiB |

### Endpoints

`<P>` is the public URL, `<p>` its path (empty for a root mount). The broker sees request paths without the proxy's prefix, as it does today, so its routes are the paths below without `<p>` except the two well-known ones that sit on the host root.

| Route (broker side) | Public URL | Method | Auth | Body | Answer |
| --- | --- | --- | --- | --- | --- |
| `/.well-known/oauth-protected-resource/mcp` | `<P>/.well-known/oauth-protected-resource/mcp` (also the RFC 9728 path form when `<p>` is empty) | GET | no | | PRM JSON |
| `/.well-known/oauth-protected-resource<p>/mcp` (only when `<p>` is not empty) | the RFC 9728 path form on the host root | GET | no | | PRM JSON |
| `/.well-known/oauth-authorization-server<p>` | the RFC 8414 form for the issuer `<P>`, on the host root | GET | no | | AS metadata JSON |
| `/oauth/register` | `<P>/oauth/register` | POST | no | JSON | `201` client |
| `/oauth/authorize` | `<P>/oauth/authorize` | GET | no | query | HTML, or `302` to a loopback client with an error |
| `/oauth/authorize/github` | | POST | cookie + CSRF | form | `303` to `/oauth/authorize/wait` |
| `/oauth/authorize/token` | | POST | cookie + CSRF | form | `303` to `/oauth/authorize/wait` |
| `/oauth/authorize/cancel` | | POST | cookie + CSRF | form | `303` to `/oauth/authorize/return` |
| `/oauth/authorize/wait` | | GET | cookie | query `p` | HTML (choose, wait, done, denied, failed, used) |
| `/oauth/authorize/return` | | GET | cookie | query `p` | HTML that sends the browser to the client with `access_denied` |
| `/oauth/token` | `<P>/oauth/token` | POST | client id | form | token JSON |
| `/oauth/revoke` | `<P>/oauth/revoke` | POST | client id | form | `200` |

- **Prefix mounts.** The AS metadata exists only on the host root (`/.well-known/oauth-authorization-server<p>`, where RFC 8414 puts it for an issuer with a path), so a prefix mount needs the proxy to route that path to the broker for every client. The root-form PRM path is needed only by a client that ignores `resource_metadata`: the challenge names `<P>/.well-known/oauth-protected-resource/mcp`, under the prefix. `docs/integrations/remote-mcp.md` gives both proxy lines and marks the first required. A 2025-03-26 client, which looks for metadata on the origin root without a path, finds it only on a root mount.
- No `/.well-known/openid-configuration`: the broker is no OpenID provider (plan 6), and RFC 8414 alone satisfies "at least one". No root-form PRM (`/.well-known/oauth-protected-resource`): its `resource` would have to be the origin, which is not the resource.
- Every OAuth route sits outside the `/v2` rules: its own method check (`405` with `Allow`), its own body limit and content type (`application/x-www-form-urlencoded` for the token, revoke and page forms, `application/json` for registration; another is `400 invalid_request` for the JSON endpoints and a `400` page for the forms), errors in the OAuth shape (below), not `wire.ErrorReply`. Every answer has `Cache-Control: no-store` (the token answer also `Pragma: no-cache`). The routes exist only when the facade is on; otherwise they are `not_found` like any unknown path.
- No CORS on any route: a browser-based MCP client (the Inspector in direct mode) is not supported, as `/mcp` itself is not.
- The paths are `wire` constants (`wire.PathOAuthRegister`, `wire.PathOAuthAuthorize`, …, `wire.PathPRM`, `wire.PathASMetadataPrefix`), used by the broker and by `oauthtest`.

**Protected resource metadata** (golden in `internal/oauth`):

```json
{"resource":"https://broker.example/mcp","authorization_servers":["https://broker.example"],"bearer_methods_supported":["header"],"scopes_supported":["bus"],"resource_name":"peerbus"}
```

**Authorization server metadata**:

```json
{"issuer":"https://broker.example","authorization_endpoint":"https://broker.example/oauth/authorize","token_endpoint":"https://broker.example/oauth/token","registration_endpoint":"https://broker.example/oauth/register","revocation_endpoint":"https://broker.example/oauth/revoke","scopes_supported":["bus"],"response_types_supported":["code"],"response_modes_supported":["query"],"grant_types_supported":["authorization_code","refresh_token"],"token_endpoint_auth_methods_supported":["none"],"revocation_endpoint_auth_methods_supported":["none"],"code_challenge_methods_supported":["S256"],"client_id_metadata_document_supported":true,"authorization_response_iss_parameter_supported":true}
```

**The scope.** One scope, `bus`: everything the remote MCP offers. It is in `scopes_supported` and in every `401` challenge. A request may name it, name nothing, or name other scope tokens (`offline_access` among them), which are dropped; the granted scope is always `bus` and the token answer says so. A `scope` that is not RFC 6749 scope syntax (`%x21 / %x23-5B / %x5D-7E` tokens separated by single spaces, at most 1 KiB) is `invalid_scope`. No `403 insufficient_scope` can happen.

**The 401 at `/mcp`** (facade on): `WWW-Authenticate: Bearer resource_metadata="<P>/.well-known/oauth-protected-resource/mcp", scope="bus"` for a missing token, plus `, error="invalid_token"` for a token that is unknown, expired, revoked or of another audience (RFC 6750). The body stays the API error object. A `403` (the policy denies the login) is unchanged. `/v2` and the facade off: `WWW-Authenticate: Bearer` as today. `writeError` takes the challenge from the route, so only `/mcp` changes.

**The session with OAuth.** The resource is `<P>/mcp` with no query, so a host that signs in by OAuth names its session in the `X-Peerbus-Session` header: a host configured with `<P>/mcp?session=laptop` either refuses the metadata (its `resource` differs from the URL it requested, RFC 9728 section 3.3) or sends that URL as `resource` and gets `invalid_target`. The query form stays for bearer-token setups; `mcp-config remote --oauth` prints the header, and the guide says so. An `oauthtest` case records the outcome.

### Redirect URIs, PKCE, resource

- **Registration** (DCR and CIMD alike): 1 to 16 URIs; each at most 512 bytes, an absolute URI of RFC 3986 characters only (no space, no raw non-ASCII, no `"`, `<`, `>`, `\`, `^`, `` ` ``, `{`, `|`, `}`, and no `'`, which would end a quoted meta refresh target), with no fragment and no user info; `https` with any host, or `http` with the host `127.0.0.1`, `[::1]` or `localhost` (RFC 8252 section 7.3; `localhost` because Claude Code registers it); any other scheme (a private-use scheme, `javascript:`, `data:`) is `invalid_redirect_uri`. A query may be registered, but none of its names may be `code`, `state`, `iss`, `error`, `error_description` or `error_uri` (the broker appends those). Stored byte for byte.
- **Matching** (`oauth.MatchRedirect(registered []string, requested string) (string, bool)`): exact string equality with one registered URI; or, for a loopback `http` URI, equality once the port is taken out of both (RFC 8252 section 7.3 and OAuth 2.1 section 8.4.2: any port at request time, whether or not the registered URI names one), the host compared as written (`localhost` does not match `127.0.0.1`). No other normalization: case, a trailing slash, percent-encoding and the query must be identical. The matched value is the requested URI with its port: the pending entry and the code keep it, and every redirect goes to it. An `https` URI never has its port relaxed.
- **An omitted `redirect_uri`** at the authorization request is the client's only registered URI when it has exactly one (OAuth 2.1 section 4.1.1), used as registered; with more than one it is the error page. At the token endpoint `redirect_uri` is optional for every client (OAuth 2.1 drops it, and PKCE S256, which every client must use, binds the code to the client that asked for it): when present it must equal the code's exactly.
- **PKCE**: `code_challenge_method` must be `S256` (absent or `plain` is `invalid_request`); `code_challenge` 43 to 128 characters of `[A-Za-z0-9-._~]`; at the token endpoint `code_verifier` 43 to 128 of the same, and `BASE64URL(SHA256(verifier))` equals the challenge (constant-time compare).
- **Resource** (`oauth.CanonicalResource(raw string) (string, error)`): parse; lowercase scheme and host; drop a default port; refuse a fragment, a query and user info; the result must equal `<P>/mcp` exactly (no trailing slash form). Absent in the authorization request: the code is bound to `<P>/mcp`, the only resource (RFC 8707 makes it optional; MCP clients send it). Present more than once, or anything else: `invalid_target`. At the token endpoint an absent `resource` takes the code's or grant's; a present one must equal it.
- **Client names** (`oauth.ValidClientName`): 1 to 100 characters, valid UTF-8, no rune of Unicode category Cc or Cf (which covers every line break but the space-like ones, U+202A-U+202E, U+2066-U+2069, U+200E, U+200F, U+061C and the zero-width characters), and no U+FFFD (what `encoding/json` writes for a lone surrogate escape). The registration body and the CIMD document must be valid UTF-8 before they are decoded, since `encoding/json` replaces an invalid byte instead of refusing it: a name is refused, never taken rewritten. Refused at DCR (`invalid_client_metadata`) and in a CIMD document (the error page). The pages render it inside `<bdi>`, so even a right-to-left name cannot reorder the text around it.

### Client registration

**DCR** `POST /oauth/register` (RFC 7591), JSON object at most 16 KiB:

| Member | Rule |
| --- | --- |
| `redirect_uris` | required, as above |
| `client_name` | optional; the client name rules (`invalid_client_metadata`) |
| `grant_types` | optional, a subset of `authorization_code`, `refresh_token`; checked and not kept: the answer always names both, because every exchange issues a refresh token |
| `response_types` | optional, `["code"]` only |
| `token_endpoint_auth_method` | optional; any value is answered as `none` (RFC 7591 lets the server replace it): the broker has public clients only |
| `application_type` | optional, `native` or `web`, recorded and echoed |
| `scope` | optional, the scope syntax; ignored |
| anything else (`client_uri`, `logo_uri`, `contacts`, …) | ignored, not stored, not echoed: the page shows no logo and no link the client chose |

Answer `201`: `{"client_id":"pbcl_<22>","client_id_issued_at":<unix>,"client_name":"…","redirect_uris":[…],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none","application_type":"native"}`. No `client_secret`, no `registration_access_token` (no management API: a client registers again). Errors `400` `invalid_redirect_uri`, `invalid_client_metadata` (an over-long body included: the endpoint answers no `413`). At the cap of 1000 clients the registration evicts, in its transaction, the client with the oldest `last_used` (or `created`) that has no unexpired code and no live grant; when every row has one, the answer is `503 temporarily_unavailable`. `last_used` is set when an authorization request names the client and when a code of it is exchanged.

**CIMD.** A `client_id` that is an `https` URL with no explicit port (443), a path with no `.` or `..` segment, no fragment, no user info and no query, at most 512 bytes, is a metadata document client. At `/oauth/authorize` (never at the token or revoke endpoint) the broker uses the cached document while it is fresh, otherwise fetches the URL: `GET`, `Accept: application/json`, no cookies, no credentials, no redirect followed (a `3xx` is a failure), at most 16 KiB read, 5 s (the request, and on their own the dial, the TLS handshake and the wait for the response headers, which the HTTP transport carries on with after a request ended: `webhook.NewClientTimeout`); through the guarded dialer of `internal/webhook` with a new public-only policy (`webhook.PublicOnly()`: any host name, the dialed address must be public global unicast, no CIDR exceptions), so a document on a private or loopback address is refused. The document must be a JSON object with `client_id` equal to the URL byte for byte, a `client_name` (the client name rules), `redirect_uris` (the rules above), and a `token_endpoint_auth_method` that is absent or `none` (`private_key_jwt` is refused with an error page that says the broker takes public clients only). The parsed document is kept in an in-memory LRU of 256 entries keyed by the URL, for `max-age` clamped to 5 minutes to 24 hours (1 hour without one; `no-store` means 5 minutes). Nothing about a CIMD client is stored in SQLite: the code and the grant carry its id and name, which is all the token and revoke endpoints and `token list` need. A failed fetch or document is the error page "the client's metadata document at <host> could not be used: <class>" (the class from `webhook.ErrorClass` or a fixed reason; never the document's content), with no redirect: the client and its redirect URIs are not known. `PEERBUS_OAUTH_CIMD=off`: a URL client id is "unknown client". The fetch is a network call: it runs in the authorize handler, which holds nothing.

### Authorization request and the pending authorization

`GET /oauth/authorize` with `response_type`, `client_id`, `redirect_uri`, `state`, `code_challenge`, `code_challenge_method`, `resource`, `scope`, `response_mode`. Checks in order:

1. `client_id` is given once and names a registered client or a usable CIMD document; else the **error page** (`400`), never a redirect. For an unknown `pbcl_` id the page says how to recover: "this client's registration is no longer known to this broker: clear the sign-in in your MCP client (in Claude Code: `claude mcp logout <name>`, or Clear authentication under `/mcp`) and sign in again."
2. `redirect_uri` is given at most once and matches (above), or is absent for a client with exactly one registered URI; else the error page, never a redirect.
3. From here every refusal is an **error response** with `error`, `error_description` (a fixed text, never an input), `state` (when given) and `iss`: for a loopback redirect URI a `302` to it; for an `https` one the error page (`400`), which names the client, shows the full redirect URI and offers a "Return to <host>" link to that same error response, because nothing yet shows that the URI deserves an automatic redirect (RFC 9700 section 4.11.2). The refusals: another parameter given twice → `invalid_request`; `response_type` other than `code` → `unsupported_response_type`; `response_mode` other than absent or `query` → `invalid_request`; PKCE → `invalid_request`; `resource` → `invalid_target`; `scope` → `invalid_scope`; `state` over 1024 bytes → `invalid_request`; the authorize rate limit or the cap of pending authorizations → `temporarily_unavailable`.
4. A pending authorization is created and the **choose page** is answered with its cookie; `last_used` of a DCR client is set.

Query parameters of a redirect are appended with `url.Values` encoding to the registered URI's own query (RFC 6749 section 3.1.2), never by string concatenation.

**Pending authorization** (`broker.pendingAuth`, in memory, under one mutex; at most 1000; an insert removes expired entries first; the sweeper removes expired ones too):

| Field | |
| --- | --- |
| `id` | 16 random bytes, base64url: the `p` of the page URLs; not a secret alone |
| `binding` | 32 random bytes, base64url: the value of the cookie `peerbus_oauth_<id>`; compared in constant time |
| `csrf` | 32 random bytes, base64url: the hidden field of every form of the page; compared in constant time |
| request | client id, client name, client kind (DCR or CIMD, with the document's host), `redirect_uri` (as matched, with its port), `state`, `code_challenge`, resource, scope |
| `status` | below |
| `notice` | the line the next page shows (a wrong token, an expired GitHub code, GitHub unreachable, too many starts) |
| device | handle, user code, verification URI, interval, device expiry (status `device`) |
| `polling` | a poll of the device flow is in flight for this entry |
| `pasteFailures` | failed token pastes |
| `code` | the plain code, from `approved` until the code expires or is used; the store has its hash |
| `login` | the signed-in login, for the done page |
| `expires` | 15 minutes after creation; on a GitHub start the device code's expiry, at most 30 minutes after creation; once `approved`, the code's expiry, again at most 30 minutes after creation (the life of the cookie) |

The cookie: `peerbus_oauth_<id>=<binding>; Path=<p>/oauth/; HttpOnly; SameSite=Strict; Max-Age=1800`, plus `Secure` when `<P>` is `https`. Several sign-ins in one browser have one cookie each. Every POST needs the cookie and the CSRF field to match the entry; the GET pages need the cookie. A request without them gets the error page "this sign-in was started in another browser or has expired: start again from your MCP client" (`403`), and changes nothing.

**States** (one entry; a transition is under the map's mutex, so two tabs cannot both complete it). `GET …/wait` shows the page of the entry's state; every POST answers `303` to `…/wait` or `…/return`, never to another origin.

| Status | Entered by | Page | Leaves to |
| --- | --- | --- | --- |
| `choose` | the authorization request | choose page | `device` (GitHub), `approved` (paste), `cancelled`, `failed` (5 failed pastes) |
| `device` | `POST …/github`: `DeviceStart` (the existing 30-per-minute limiter; `rate_limited` stays in `choose` with the notice "too many sign-ins are starting: try again in a minute"; another error stays in `choose` with "GitHub could not be reached: try again") | wait page: user code, the verification link, `<meta http-equiv="refresh" content="<interval>">` | `approved` (poll ok and admitted), `denied` (`ErrNotAllowed`), `choose` with a notice (`ErrUnknownHandle`: the code expired or was refused on GitHub; the user may start again), `cancelled`; any other poll error stays in `device` with "GitHub could not be reached: trying again" |
| `approved` | a completed sign-in: the code is stored | done page | `used` (the code was exchanged), gone at the code's expiry |
| `used` | the token endpoint | "signed in, you can close this tab" | gone at expiry |
| `denied` | the policy refused the GitHub account | "this GitHub account is not allowed on this broker" and a return button (the cancel form) | `cancelled` |
| `failed` | the fifth failed paste | "too many failed tries" and the return button | `cancelled` |
| `cancelled` | the cancel form (also the return button of `denied` and `failed`) | `GET …/return`: the return page, which sends the browser to the matched redirect URI with `error=access_denied`, `state` and `iss` | gone |
| (expired) | the clock | the error page "this sign-in has expired: start again from your MCP client" (no redirect: the client gave up on it) | gone |

**The device-flow poll.** A load of the wait page in `device` with no poll in flight sets `polling`, releases the mutex and calls `DeviceFlow.Poll` once, with no hold held, on `context.WithoutCancel(r.Context())` bounded by 30 s, so a tab closed while GitHub hands out its token does not lose the approval. A load while a poll is in flight renders the wait page and polls nothing: `GitHub.Poll` deletes the handle before it identifies the account, and a second poll meanwhile would read `ErrUnknownHandle` and reset an entry that is about to be approved. The result is applied under the mutex to the same entry and only while it is still in `device` with that handle; `polling` is cleared either way. The provider throttles (it answers `pending` without asking GitHub before `nextPoll`), so reloads cannot make the broker hammer GitHub. A completed poll calls `Service.admit(id, codeCredential)` and moves the entry to `approved`; when the entry is no longer in `device` (cancelled or expired meanwhile) the admit is still done (the login was approved) but the code row is deleted again and the page says it expired.

**The pages** (`internal/oauth/pages.go`, `html/template` from embedded files, one layout):

- Headers on every page: `Content-Type: text/html; charset=utf-8`, `Cache-Control: no-store`, `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`. No script, no external resource. `form-action 'self'` holds because every form POSTs to the broker and is answered with a same-origin `303`; the browser reaches the client only from a GET page (meta refresh and link), so it does not matter whether a browser applies `form-action` to the redirects of a form submission (Chromium and WebKit are reported to).
- Every value that came from a client (`client_name`, the redirect URI and its host, `state` never shown) goes through `html/template` contextual escaping. The client name, already free of Cc and Cf characters, is rendered inside `<bdi>`; a DCR name is followed by "(name chosen by the client, not verified)", a CIMD name by "(metadata published at <client_id host>)". The full redirect URI is shown in its own `<code>` element with its host in `<strong>`; for a loopback host with the note "the code goes to a program on the computer where you started the sign-in".
- **choose**: "<client> asks to use peerbus at <issuer> as you. The sign-in returns to <redirect URI>." On a GitHub broker: a form posting to `<P>/oauth/authorize/github` ("Sign in with GitHub"), with the line "GitHub will ask you to let this broker read your public profile" and, when the broker allows an org (`GitHubAllowedOrgs` is not empty, so `Start` asks for `read:org`), "and your organization memberships (read:org)", then "the broker reads who you are and keeps no GitHub token". Always: a form posting to `<P>/oauth/authorize/token` with a password field ("Use a peerbus token: the `token` field of `credentials.json` in your peerbus config directory, the value of `PEERBUS_TOKEN`, or a static token from the operator"), and a cancel form. The notice line when the entry has one.
- **wait**: the user code in large type, the link to the verification URI, opened in a new tab (`target=_blank`, `rel="noopener noreferrer"`) so the page that polls stays open, "This page checks again every N seconds", the notice, the cancel form.
- **done**: "Signed in as <login>. Returning to <client>…", `<meta http-equiv="refresh" content="3;url=<redirect URL>">`, a "Continue" link to the same URL, and fallback (a): the URL in a read-only `<input>` with "If this browser is not on the computer that runs <client>, copy this address and open it there: Claude Code asks for it at its prompt; for another client run `peerbus login --paste` on that computer and paste it." The redirect URL is the matched `redirect_uri` with `code`, `state` and `iss`.
- **return**: "Returning to <client>…" with the meta refresh and the link to the matched `redirect_uri` with `error=access_denied`, `state` and `iss`.
- **error**: one sentence, `400`/`403`; no redirect; a link only on the step-3 error page of an `https` client (the error response built from the matched URI, as above) and nowhere else.

**No open redirect**: the broker sends the browser only to a `redirect_uri` that matched a registered one for the client named in the same request (or stored in the pending entry), and only to `<P>/oauth/authorize/wait` and `<P>/oauth/authorize/return` otherwise. It does so automatically before a user action only for a loopback URI; an `https` URI is reached before a user action only by the user's click on the error page's link, which shows it. Nothing else in a request picks a redirect target.

### Completing a sign-in

- **GitHub** (`status device`): as above. `admit` is generalized: `Service.admit(id identity.Identity, cred credential)` where `credential` is a login token (today's `store.Login`) or a facade code (`store.LoginWithCode(identity, codeRow)`): identity upsert, the hand-over and the code insert in one transaction, with `holders` locked; the `login` audit event and the hand-over handling as today. `store.Login` and `store.LoginWithCode` are called by `admit` alone.
- **Token paste** (`POST …/token`, fields `p`, `csrf`, `token`): the token is looked up **only among login tokens** (`authenticate` of the `/v2` kind; a facade token is "this token does not work on this broker"); the caller is then held (`hold`), and under the hold `store.IssueCode(codeRow)` inserts the code for the caller's identity (login, provider and subject read from the identity row in the same transaction) with `parent` = the caller's token hash. A failure sets the notice and counts a failure (5 per entry, the pastes being checked counted: `pendingMap.startPaste` reserves a check, `pasteFailed` or `pasteDone` ends it, so pastes sent at once with one cookie check no more than 5 tokens; a whole-broker limit of 30 failures a minute answers the notice "too many failed tries on this broker: try again in a minute" without checking the token, and a refused token keeps its cost of it even when the entry left choose meanwhile). The token is never echoed, logged or kept.
- **The code**: `pbac_` + 32 random bytes base64url. Stored row: hash, client id, client name, `redirect_uri` (as matched), challenge, resource, scope, login, provider, subject, parent (empty for GitHub), method (`github` or `token`), created, expires (5 minutes), used (0 or the time).

### Token endpoint

`POST /oauth/token`, form, at most 8 KiB. An `Authorization: Basic` header is `401 invalid_client` with `WWW-Authenticate: Basic` (no client has a secret). Rate limit: 300 a minute for the broker, and a successful answer gives its token back (`rateLimiter.refund`), so only failures use the budget up; past it `429` with `Retry-After` and `{"error":"temporarily_unavailable"}`. No per-client limit: `client_id` is chosen by the caller, and one CIMD client id is shared by every user of that client.

The endpoint never reads `oauth_clients` or the CIMD cache: the code and the grant carry the client id, and the check is equality with the request's `client_id` (an unknown or evicted client id is `invalid_grant`).

`grant_type=authorization_code`: `code`, `client_id`, `code_verifier`, optional `redirect_uri`, optional `resource`, optional `scope` (ignored). Under the read side of `Service.holders` (a hand-over waits for it), one transaction (`store.ExchangeCode`):

1. the code row by hash exists and is not expired, else `invalid_grant`;
2. `client_id` equals the row's, `redirect_uri` (when given) equals the row's exactly, the verifier matches the challenge, `resource` (when given) equals the row's: else `invalid_grant` (`invalid_target` for the resource), and nothing changes;
3. the code is unused, else `invalid_grant` and the grant issued from it is revoked (reason `code_reuse`): only a request that passed step 2, the client's own retry or a thief who holds the verifier too, revokes (OAuth 2.1 section 4.1.3);
4. `grantUsable` for the code's account (the identity row has the row's provider and subject, the provider is the broker's, a parent token (paste) exists unrevoked and unexpired, `provider.Allowed` admits the identity: the policy is in memory, no call, no wait): else `invalid_grant`, and the code stays unused until it expires;
5. mark the code used; create the grant (client id and name from the code; `expires` = the refresh token's expiry, capped by `PEERBUS_TOKEN_TTL`; `family` = the hash of a new family secret of 16 random bytes, which every refresh token of the grant carries); insert the access and the refresh token; when the login now has more than 50 live grants, revoke the oldest (`superseded`).

After the transaction `last_used` of a DCR client is set (a missing row changes nothing). Nothing is issued to a denied account. The `oauth_grant` audit event is written, and the answer:

```json
{"access_token":"pbat_<43>","token_type":"Bearer","expires_in":3600,"refresh_token":"pbrt_<22>.<43>","scope":"bus"}
```

A refresh token is `pbrt_`, the family secret of its grant (16 random bytes in base64url, 22 characters), `.` and 32 random bytes in base64url; the stored hash is of the whole token. A token without that shape is `invalid_grant` before the store is asked.

`grant_type=refresh_token`: `refresh_token`, `client_id`, optional `resource`, `scope`. Under the same lock, one transaction (`store.Refresh`):

1. the token row by hash is a refresh token, else `invalid_grant`. A token with no row whose family secret hashes to a grant's `family` is a rotated token of that grant whose row was deleted (the bound of step 6, or the sweep of expired rows): it goes on as a token rotated at an unknown time, so step 3 takes it for reuse whenever it comes, and the bound on the rows never turns reuse detection off;
2. its grant's `client_id` equals the request's and `resource` (when given) equals the grant's, else `invalid_grant` (`invalid_target` for the resource) and nothing revoked: the presenter is not the client;
3. the token was rotated already (`used` set): within 30 seconds of its rotation `invalid_grant` and nothing revoked (two refreshes of one client that raced: the other one got the new pair); later, **reuse**: revoke the grant (reason `refresh_reuse`), `invalid_grant`;
4. the token or the grant is revoked or expired, or the grant is `PEERBUS_TOKEN_TTL` or more past its creation (a TTL lowered since its last rotation: the rotation would hand out a pair born expired), or `grantUsable` refuses it for a lasting reason (the identity row gone or held by another subject, the parent gone, another resource, the facade off): `invalid_grant`;
5. `grantUsable` refuses it for a passing reason (`provider.Allowed` refuses the identity, or the identity row's provider is not the broker's): `invalid_grant` and nothing changes (like a login token, the grant and this refresh token work again once the deny is lifted or the provider switched back);
6. mark the token used; insert a new access token and a new refresh token; set the grant's `expires` to the new refresh token's expiry (capped by `PEERBUS_TOKEN_TTL` after the grant's creation); delete the grant's rotated refresh rows beyond the newest 10 and its live access rows beyond the newest 10. The earlier access tokens stay live to their own expiry, so requests in flight are not refused.

Errors are `400` `{"error":"<code>","error_description":"<fixed text>"}` with `invalid_request`, `invalid_grant`, `unsupported_grant_type`, `invalid_target`, `invalid_scope`; `401 invalid_client` for a Basic header; `429`; `500 server_error` with nothing but that. No error repeats a code, a token, a verifier or a client-chosen string.

### Grants and tokens: the refresh family

| Object | States |
| --- | --- |
| grant | `active` → `revoked` (reason `client`, `logout`, `refresh_reuse`, `code_reuse`, `operator`, `left_org`, `superseded`) or `expired` (its current refresh token expired, or `PEERBUS_TOKEN_TTL` after creation, when set); deleted with the login on a hand-over |
| refresh token | `live` → `used` (rotated; its row kept while it is among the grant's newest 10 rotated ones, and at most until its own expiry) → presenting it again after the 30-second grace revokes the grant, and so does presenting it after its row was deleted (it carries its grant's family secret); `expired` 30 days after issue; `revoked` with the grant |
| access token | `live` → `expired` (1 hour) or deleted as the 11th live one of its grant; `revoked` with the grant |

**`grantUsable(grant, now)`**, the one check of a grant: the facade is on; the grant is not revoked and not expired; its resource equals the current `<P>/mcp`; the identity row of its login has the grant's provider and subject, and that provider is the broker's (`unauthorized` otherwise, as a login token under another provider); the parent token, when set, exists unrevoked and unexpired; `provider.Allowed` admits the identity (`forbidden` otherwise, as a login token). It is pure over the store rows it reads and makes no call.

Access token at `/mcp` (`Service.authenticateMCP`): hash; a login token row is authenticated as today; otherwise, with the facade on, the `oauth_tokens` row: kind `access`, not revoked, not expired, then `grantUsable` of its grant. The caller is `Caller{Login, TokenHash, Grant}`, and `recheck` (every `hold`) runs the same path for it. `/v2` (`Authenticate`): a hash found among facade tokens is `unauthorized` "this token was issued for the remote MCP (/mcp) only: use a login token here".

`/v2` refuses facade tokens on purpose: the token was requested for the resource `<P>/mcp`, and both revisions say a server MUST accept only tokens issued for it as audience; a host's OAuth token then grants nothing beyond `/mcp` (no streams, no signed sends, no `logout` of someone's login token). `/mcp` also takes login tokens, which are the broker's own credential for all of its API, issued by the same broker that is the authorization server: no other party's token is accepted or passed on, and the headless setup keeps working.

**Webhooks set through a facade token.** A webhook is bound to its owner's token, and an access token lives an hour. A facade caller's webhook row stores `oauth:<grant id>` in `token_hash`. One helper, `ownerOf(row store.Webhook) Caller`, turns a stored `token_hash` into the owner: `oauth:<id>` becomes `Caller{Login, TokenHash: "oauth:<id>", Grant: id}`, anything else `Caller{Login, TokenHash}` as today; `WebhookSet` and `loadWebhooks` both use it, and `recheck` of a caller whose `TokenHash` is `oauth:<id>` runs `grantUsable` of that grant. So the webhook keeps delivering across refreshes and broker restarts, and the worker disables it (`worker.lost`: a `401` or `403`) when the grant is revoked, expires, loses its resource to a changed public URL or is denied by the policy, as a login token's webhook is when its token goes or its login is denied. A broker started with the facade off leaves such a webhook inactive: `inspectWebhook` gives it the reason `oauth_off` (`wire.InactiveOAuthOff`), so `loadWebhooks` logs it (session and reason, as for a missing key or allowlist) and writes nothing, and `webhook show` reports it `inactive` with that reason; setting the public URL again brings it back at the next start.

### Revocation

| Path | Effect on facade grants | Kind |
| --- | --- | --- |
| `POST /oauth/revoke` (RFC 7009: `token`, optional `token_type_hint`, `client_id`) | the grant of the token (access or refresh) when its `client_id` matches the grant's; reason `client`; always `200` with an empty body, unknown token included; `400 invalid_request` without `token` or `client_id` | permanent |
| `POST /v2/auth/logout` with a login token | the token as today, and in the same transaction every grant whose parent is that token; reason `logout` (a static token cannot be logged out, as today) | permanent |
| `peerbus token revoke --login L` | the login's tokens as today (static skipped), all its grants and its unused codes (`store.RevokeTokensFor` gains both); prints both counts; no audit row (single writer, unchanged) | permanent |
| the GitHub re-check | `store.RevokeTokensOf(id)` revokes the grants and deletes the unused codes of that account in the same transaction (provider and subject checked), so a code approved just before the re-check cannot be exchanged after it; reason `left_org` | permanent |
| a hand-over | `handOver` deletes the login's codes, grants and tokens with its login tokens; `Handover.Grants` counts the grants; `recordHandover` writes an `oauth_revoke` with that count | permanent |
| a static token taken out of `PEERBUS_STATIC_TOKENS`, or moved to another login | `SyncStaticTokens` deletes (or moves) the token and, in the same transaction, revokes the grants pasted from it that are not the new holder's (reason `parent_gone`) and deletes their unused codes; it returns them (`StaticSync.Orphaned`) and the start audits them (`Service.AuditStaticSync`), so a configuration restored before any sweep brings nothing back. The sweeper revokes a grant whose parent expired and was pruned (also `parent_gone`) | permanent |
| the policy denies the login | every use is refused (`403` at `/mcp`, `invalid_grant` at a refresh, a webhook owned by the grant disabled), nothing is revoked or audited, and the grant works again once the deny is lifted, as a login token does | temporary |
| a provider switch | the identity row's provider is not the broker's: every use is refused (`401` at `/mcp`, `invalid_grant` at a refresh, an owned webhook disabled), nothing is revoked or audited; switching back restores it unless a login of the new provider took the name meanwhile (a hand-over, above), as for login tokens | temporary |

`peerbus token list --login L` adds one line per live grant: `oauth  <grant id>  client <client id> "<client name>"  created <t>  expires <t>`, the name through `framing.Field`.

### Store (`internal/store/oauth.go`, tables in `schema_added.sql`)

```sql
-- OAuth clients of the MCP facade registered by DCR. redirect_uris is a JSON
-- array. last_used is set by an authorization request and a code exchange.
CREATE TABLE IF NOT EXISTS oauth_clients (
    id               TEXT PRIMARY KEY,
    name             TEXT NOT NULL DEFAULT '',
    redirect_uris    TEXT NOT NULL,
    application_type TEXT NOT NULL DEFAULT '',
    created          INTEGER NOT NULL,
    last_used        INTEGER NOT NULL DEFAULT 0,
    exchanged        INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_oauth_clients_last_used ON oauth_clients (last_used);

-- Authorization codes, by hash. used is 0 until the exchange. parent is the
-- hash of the login token the code was pasted from, '' for a GitHub sign-in.
CREATE TABLE IF NOT EXISTS oauth_codes (
    hash           TEXT PRIMARY KEY,
    client_id      TEXT NOT NULL,
    client_name    TEXT NOT NULL DEFAULT '',
    redirect_uri   TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    resource       TEXT NOT NULL,
    scope          TEXT NOT NULL,
    login          TEXT NOT NULL,
    provider       TEXT NOT NULL,
    subject        TEXT NOT NULL,
    parent         TEXT NOT NULL DEFAULT '',
    method         TEXT NOT NULL,
    created        INTEGER NOT NULL,
    expires        INTEGER NOT NULL,
    used           INTEGER NOT NULL DEFAULT 0,
    grant_id       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_oauth_codes_login ON oauth_codes (login);
CREATE INDEX IF NOT EXISTS idx_oauth_codes_client ON oauth_codes (client_id);

-- A grant: one refresh family. revoked is 0 while active. expires is the
-- expiry of its current refresh token, capped by the token TTL. family is the
-- hash of the family secret every refresh token of the grant carries, so a
-- rotated token whose row is gone is still known as one of the grant's.
CREATE TABLE IF NOT EXISTS oauth_grants (
    id             TEXT PRIMARY KEY,
    client_id      TEXT NOT NULL,
    client_name    TEXT NOT NULL DEFAULT '',
    login          TEXT NOT NULL,
    provider       TEXT NOT NULL,
    subject        TEXT NOT NULL,
    parent         TEXT NOT NULL DEFAULT '',
    resource       TEXT NOT NULL,
    scope          TEXT NOT NULL,
    method         TEXT NOT NULL,
    created        INTEGER NOT NULL,
    expires        INTEGER NOT NULL,
    revoked        INTEGER NOT NULL DEFAULT 0,
    revoked_reason TEXT NOT NULL DEFAULT '',
    family         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_oauth_grants_family ON oauth_grants (family);
CREATE INDEX IF NOT EXISTS idx_oauth_grants_login ON oauth_grants (login);
CREATE INDEX IF NOT EXISTS idx_oauth_grants_parent ON oauth_grants (parent);
CREATE INDEX IF NOT EXISTS idx_oauth_grants_client ON oauth_grants (client_id);

-- Access and refresh tokens of the grants, by hash. used is when a refresh
-- token was rotated.
CREATE TABLE IF NOT EXISTS oauth_tokens (
    hash     TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL,
    kind     TEXT NOT NULL,
    created  INTEGER NOT NULL,
    expires  INTEGER NOT NULL,
    used     INTEGER NOT NULL DEFAULT 0,
    revoked  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_grant ON oauth_tokens (grant_id);
```

The header of `schema_added.sql` (and the `CLAUDE.md` pitfall) now allows `CREATE INDEX IF NOT EXISTS` on a table of this file next to `CREATE TABLE IF NOT EXISTS`; nothing in it touches an existing table.

Store calls (the broker makes every token, code and id and passes hashes in; `check` is the broker's in-memory part of `grantUsable`, the provider name and the policy, called inside the transaction):

- `RegisterClient(c Client) (Client, error)`: evicts at the cap as above, `ErrClientLimit` when nothing can go; `GetClient(id)`; `TouchClient(id, exchanged bool)`.
- `LoginWithCode(id Identity, code Code) (Identity, Code, *Handover, error)`; `IssueCode(login string, code Code) (Code, error)` (identity read and code insert in one transaction; `ErrUnknownIdentity` when the row changed holder).
- `ExchangeCode(ex CodeExchange, check func(Identity) error) (Grant, error)`: `CodeExchange` holds the code hash, the client id, the redirect URI (empty when not sent), `S256(verifier)` (compared in constant time with the stored challenge), the resource (empty when not sent), the new grant id and token rows, the lifetimes and the cap; the sentinel errors name the step (`ErrGrantInvalid`, `ErrBindingMismatch`, `ErrCodeReused`, `ErrGrantRefused`).
- `Refresh(r RefreshExchange, check func(Identity) error) (Grant, error)`: the same pattern, with the grace and the row bounds.
- `LookupFacadeToken(hash) (Token, Grant, error)`; `GetGrant(id) (Grant, error)`; `GrantAccount(g Grant) error` (the identity row and parent part of `grantUsable`, in one read transaction).
- `RevokeGrant(id, reason)`; `RevokeToken` (which now also revokes, in its transaction, the grants whose parent is the token, and returns their count, for `logout`); `RevokeTokensFor` and `RevokeTokensOf` (grants revoked and unused codes deleted, counts returned); `ListGrants(login)`; `PruneOAuth(now)`.

Every write that names an identity checks its provider and subject in the transaction. Times are unix nanoseconds, `0` "not set", as everywhere.

`PruneOAuth(now)` (called by `Sweep`): codes 1 hour after their expiry; grants revoked or expired more than 24 hours ago, with their tokens; access tokens that have expired, refresh tokens expired more than 24 hours ago; grants whose parent token row is gone, revoked or now another login's are revoked (`parent_gone`: the token expired and was pruned; a static token that left the configuration or moved had its grants revoked by `SyncStaticTokens` already; a logout revokes its grants itself, with `logout`); DCR clients per the retention rule (never exchanged and older than 24 hours; or no unexpired code, no live grant and `last_used` older than 365 days). The pending map and the CIMD cache are pruned by `Sweep` too.

### Rate limits and bounds

| What | Limit |
| --- | --- |
| `POST /oauth/register` | 30 a minute for the broker |
| `GET /oauth/authorize` creating a pending authorization | 60 a minute for the broker |
| CIMD fetches (a fresh cached document costs nothing) | 30 a minute for the broker, a bucket of its own taken before the authorize limit (the fetch is step 1 of the request) |
| device-flow starts (page and `/v2/auth/device/start` together) | 30 a minute for the broker (the existing limiter) |
| failed token pastes | 5 per pending authorization, pastes in flight counted; 30 a minute for the broker |
| `POST /oauth/token` | 300 failed requests a minute for the broker (successes refunded) |
| `POST /oauth/revoke` | 300 a minute for the broker |

Whole-broker limits, as for device starts: the broker usually sits behind a proxy and sees one address, and whoever can reach it can use a limit up, which delays sign-ins and refreshes and never exposes anything. The limits keep the work and the memory a stranger can cost bounded; the caps (clients with eviction, CIMD documents, pending authorizations, grants per login, rows per grant) keep the storage bounded.

### Audit events

| Event | Members | When |
| --- | --- | --- |
| `login` (existing) | `login`, `provider`, `via` | a GitHub sign-in on the authorize page, as for `auth/device/poll` |
| `oauth_grant` | `login`, `client_id`, `grant`, `method` (`github` or `token`) | a code exchanged for a new grant |
| `oauth_revoke` | `login`, `reason`, and `grant` with `client_id` for one grant or `grants` (a count) for several | every permanent revocation path above that the broker carries out (not `peerbus token revoke`, which writes none); the temporary refusals write nothing |

No event holds a token, a code, a verifier, a `state`, a redirect URI or a client name. Registrations are logged (`oauth client registered`, `client_id`) and not audited: they need no account. Log lines name the client id, the login and the grant id, never a secret; the redirect URI by scheme and host only. No code wraps or prints a `url.Parse` or `url.ParseQuery` error of a value that may hold a code or a token (those errors quote their input).

### Errors

| Where | Shape | Codes |
| --- | --- | --- |
| `/oauth/register` | RFC 7591 JSON | `invalid_redirect_uri`, `invalid_client_metadata` (400), `temporarily_unavailable` (429, 503) |
| `/oauth/authorize` before the client and redirect URI are trusted | HTML error page, 400/403 | unknown client (with the recovery hint), unusable CIMD document, missing, duplicated or unregistered `redirect_uri`, an expired or foreign sign-in |
| `/oauth/authorize` after | loopback: `302` with `error`, `error_description`, `state`, `iss`; https: the error page with a link to that response | `invalid_request`, `unsupported_response_type`, `invalid_scope`, `invalid_target`, `temporarily_unavailable`, `server_error` |
| `/oauth/authorize/return` | the return page, then the client gets `access_denied` | `access_denied` |
| `/oauth/token` | RFC 6749 JSON | `invalid_request`, `invalid_client` (401, Basic only), `invalid_grant`, `unsupported_grant_type`, `invalid_scope`, `invalid_target`, `temporarily_unavailable` (429), `server_error` (500) |
| `/oauth/revoke` | RFC 7009 | `200` always for a well-formed request; `invalid_request`; `temporarily_unavailable` (429) |
| `/mcp` | API error object | `401 unauthorized` with the OAuth challenge; `403 forbidden`; also when the first hold of a request refuses the caller after the body was read (a refusal after a hold was granted is an in-band tool error of the members it stops) |
| `/v2/*` with a facade token | API error object | `401 unauthorized` |

`internal/oauth` holds the codes as constants and `oauth.Error{Code, Description, Status}`; descriptions are fixed texts.

### Package layout and imports

```
internal/oauth/            package oauth: pure protocol pieces, no I/O
  metadata.go              PRM and AS metadata types and builders (goldens)
  redirect.go              ValidateRedirectURI, MatchRedirect (RFC 8252 loopback ports)
  pkce.go                  ValidPKCE (a verifier or a challenge), S256
  resource.go              CanonicalResource, ValidPublicURL
  request.go               ParseRegistration, ParseAuthorize, ParseTokenRequest, ParseRevoke, scope syntax, ValidClientName
  cimd.go                  ValidCIMDClientID, ParseClientDocument, CacheLifetime
  errors.go                Error, the codes, AppendQuery (redirect building)
  pages.go, pages/*.tmpl   the page templates (embedded), Render
internal/broker/
  oauth.go                 config, routes, metadata, the challenge
  oauthclients.go          registration, the CIMD fetch and its LRU
  oauthpending.go          the pending map
  oauthauthorize.go        the authorize request, the pages' handlers, the sign-in
  oauthtoken.go            the token and revoke endpoints
  oauthauth.go             grantUsable, authenticateMCP, ownerOf
internal/store/oauth.go    the tables' store calls
internal/oauthtest/        the Go OAuth client harness (imported by tests only)
```

Import graph: `wire` ← `oauth`; `oauth`, `webhook` ← `broker` (already imports `webhook`); `oauth`, `wire` ← `oauthtest`; `oauthtest` is imported by tests only, like `mcptest` (the tests of `broker`, `integration` and `e2e`). `oauth` imports no `framing`: client names are refused, not rewritten. `webhook` gains `PublicOnly()` and `Client.Get`; it imports nothing new. `oauth` ← `cli` (`login --paste` takes `IsLoopbackHost` and `ValidPort` from it, so the loopback rule is written once).

### `peerbus login --paste`

What `login` has: `--token-stdin` reads all of stdin to EOF (no prompt; on a terminal the user ends it with Ctrl-D) and stores the token after `whoami`; `--start`/`--finish` split the device flow for an agent; the default runs the device flow, which already works with a browser on any device. What is missing for a terminal whose browser is elsewhere: a one-line paste, and a way to hand an MCP client on this machine the redirect URL a browser on another machine ended on (Claude Code has its own prompt for that; other clients do not).

`peerbus login --paste [--url URL] [--github-api-url URL]`: prints `paste a peerbus token, or the address the broker's sign-in page showed, and press Enter:` to stderr, reads **one line** from stdin (at most 4096 bytes, trailing CR/LF and surrounding spaces dropped), then:

- **a final redirect URL**: the line parses as an `http` URL whose host is `127.0.0.1`, `[::1]` or `localhost`, with an explicit port, and whose query holds `code` or `error` (a success or an error response of the authorize page): the command sends `GET` to exactly that URL (no proxy, no redirect followed, 10 s, nothing read beyond 4 KiB, the connection to a loopback address only, checked on the dialed address) and prints `delivered the sign-in to the client on localhost:<port> (HTTP <status>)`, exit 0 for a `2xx` or `3xx`, 1 otherwise (`the client on localhost:<port> answered HTTP <status>`, `the client on localhost:<port> took the connection and gave no answer: is it still waiting?` when a connection was made, `nobody listens on localhost:<port>: is the client still waiting?` when none was, or `the sign-in address does not lead to this machine: nothing was sent`). It stores nothing, needs no `--url` and never prints the query.
- **any other line holding `://`** (an `https` URL, a non-loopback host, a loopback URL without a port or without `code`/`error`, a URL that does not parse): exit 2 with the fixed message `not a token and not a sign-in address: paste the address from the field of the sign-in page, or a token alone`, without contacting any broker or client, and without repeating the line or a parse error. A token that contains `://` still goes in through `--token-stdin`.
- **anything else** is taken as a token and goes through exactly the `--token-stdin` path (the same checks, `whoami`, `saveLogin`, messages and exit codes; `--url` or the stored address as there).

`--paste` excludes `--token-stdin`, `--start`, `--finish`, `--json`, `--wait` (exit 2, as the other exclusive flags). The usage line becomes `peerbus login [--url URL] [--token-stdin | --paste | --start [--json] | --finish [--wait D]] [--github-api-url URL]` (`TestUsageNamesEveryFlag` holds it to the flag set). A `curl '<the URL>'` on that machine does the same; the guide says so.

### `peerbus mcp-config remote --oauth`

Prints the `remote` entry without the `Authorization` header (the host signs in itself) and keeps `X-Peerbus-Session` (with OAuth the session must be the header, never the `?session=` query):

```json
{
  "mcpServers": {
    "peerbus": {
      "type": "http",
      "url": "https://broker.example/mcp",
      "headers": {
        "X-Peerbus-Session": "remote"
      }
    }
  }
}
```

and a stderr note `sign in from the host: in Claude Code run /mcp and choose Authenticate, or claude mcp login peerbus`. `--oauth` with another host than `remote` is exit 2. Golden added. It does not ask the broker whether OAuth is on (it stays offline); `docs/integrations/remote-mcp.md` says a broker without it answers the host with a plain `401`, after which the host reports that it cannot sign in, and the token way is the fallback.

### Hold, admit and the account

- The authorize page's GET and POST handlers hold nothing while they call GitHub (`Start`, `Poll`) or fetch a CIMD document.
- The device-flow sign-in is recorded by `Service.admit` (identity, hand-over and code in one transaction, callers shut out), the only caller of `store.Login` and `store.LoginWithCode`.
- The paste path authenticates the token, then `hold`s the caller and issues the code under the hold, in a transaction that reads the identity row; the code carries the provider and subject it read.
- The exchange and the refresh run under the read side of `Service.holders` and check, in their transaction, that the identity row still has the code's or grant's provider and subject: a code issued to one account never yields tokens for the next holder of its name, and a hand-over deletes the login's codes and grants in its own transaction.
- `/mcp` with a facade token: `serveMCP` authenticates before the body (no hold), each tool call `hold`s (`recheck` runs `grantUsable`), as for a login token. Every change of state a tool call makes runs under its hold. When the first hold of a request refuses the caller (the token expired or was revoked while the body was read, the login changed hands, the policy denies it), nothing has changed, and the whole request is answered as the check before the body does (`401` with the OAuth challenge, so a host refreshes and sends it again, or `403`), not a `200` with an in-band tool error. When a hold refuses the caller after one was granted (a later member of a batch), a whole-request `401` would make the host repeat the members that ran, and some are not idempotent (a `bus_subscribe` with `from` placed again at a later head skips what arrived meanwhile, an unsubscribe, an ack): the batch is a `200`, the members that ran keep their replies, and the refused member and each one after it are an in-band tool error that ran nothing (`mcpBus.held`, `refusedRequest`). A webhook worker holds its `oauth:<grant>` owner the same way.
- `RevokeTokensOf` (the re-check) revokes the account's grants and deletes its unused codes only while its row has that provider and subject.

## What Goes Where

- **Implementation Steps**: code, tests, docs and skills in this repository, and the hand checks of Task 14 on the development machine.
- **Post-Completion**: a real GitHub device flow on the authorize page, Claude Code's interactive `/mcp` Authenticate with a browser, a browser on another machine (fallback (a) with Claude Code's prompt and with `login --paste`), a broker behind a TLS proxy under a path prefix, a session longer than an hour with parallel tool calls, other hosts (Codex, the Inspector in proxy mode).

## Implementation Steps

### Task 1: Protocol pieces

Commit: `feat(oauth): add the protocol pieces of the mcp authorization facade`

**Files:**
- Create: `internal/oauth/metadata.go`, `redirect.go`, `pkce.go`, `resource.go`, `request.go`, `cimd.go`, `errors.go`, `doc.go`, and their `_test.go` files, `internal/oauth/testdata/*.golden`
- Modify: `internal/wire/` (the OAuth path constants), `CLAUDE.md` (map entry, import graph)

- [x] read the RFC and draft sections named under "The specifications" and correct "Technical Details" where they differ (record each correction here as a ➕ line)
  - ➕ the RFC texts were not re-fetched in this run (no network tool in the unattended run): the sections were applied from the RFC text as known, and the differences below are the ones found
  - ➕ RFC 6749 section 5.2 and 4.1.2.1: `error_description` is limited to `%x20-21 / %x23-5B / %x5D-7E`, so no `"` and no `\`. Every fixed description of `internal/oauth` obeys it (`ValidDescription`, checked by the tests), and `Error.Status` defaults are 400, 401 for `invalid_client`, 429 for `temporarily_unavailable`, 500, 403
  - ➕ RFC 7636 section 4.6: a code verifier that does not match is `invalid_grant`, so `ParseTokenRequest` answers a syntactically impossible verifier with `invalid_grant`, not `invalid_request`
  - ➕ `ValidClientName` also refuses Zl and Zp (U+2028, U+2029) and a name of spaces only: U+2028 and U+2029 are not in Cc or Cf, yet the test list and the intent (no line break) need them refused
  - ➕ RFC 6749 section 4.1.3 makes `redirect_uri` required at the token endpoint when the authorization request had it; the plan (OAuth 2.1 section 4.1.3, PKCE binds the code) keeps it optional, `ParseTokenRequest` reports `RedirectURIGiven` and the broker compares only when given
  - ➕ RFC 8252 section 8.3 prefers `127.0.0.1` and `[::1]` and calls `localhost` NOT RECOMMENDED: kept because Claude Code registers it (as the plan says)
  - ➕ RFC 9111: `no-cache` means revalidate every time, so `CacheLifetime` treats it like `no-store` (5 minutes)
  - ➕ an empty `scope` parameter is read as an absent one (the scope syntax needs a token, but clients send `scope=`), at the authorization request, the token request and the registration
  - ➕ `wire` also gains `PathPRMPrefix`, and `oauth` the helpers `Resource`, `IsLoopbackHost`, `ValidateRedirectURIs`, `ValidDescription`, `PRMURL`, `Error.Values`
- [x] `ValidPublicURL` and `CanonicalResource` per "Configuration" and "Redirect URIs, PKCE, resource"
- [x] `ValidateRedirectURI` (RFC 3986 characters, no `'`, the reserved query names) and `MatchRedirect` (exact, or a loopback URI equal with the ports taken out of both; returns the requested URI)
- [x] `ValidChallenge`, `ValidVerifier`, `S256`, `VerifyS256` (constant-time)
  - ➕ review: the two validators became one `ValidPKCE`, and `VerifyS256` went (no caller: the store compares the S256 of the verifier with the code's challenge in constant time); `ValidPort` is the one port check of the package and of `login --paste`
- [x] `ValidClientName` (length, UTF-8, no Cc or Cf rune)
- [x] the metadata builders (PRM, AS metadata with `client_id_metadata_document_supported` from a parameter); `Error`, the codes, `AppendQuery` (`url.Values` on top of the registered URI's query)
- [x] `ParseRegistration`, `ParseAuthorize` (duplicated parameters reported per name, so the broker can tell `client_id` and `redirect_uri` from the rest; `response_mode`), `ParseTokenRequest` (`redirect_uri` optional), `ParseRevoke`, the scope syntax; `ValidCIMDClientID` (https, no port, no dot segment, no query), `ParseClientDocument` and `CacheLifetime`
- [x] tests: redirect validation table (https any host, http loopback three hosts, http other host, private-use scheme, `javascript:`, fragment, user info, over 512 bytes, 17 URIs, a space, a `'`, raw non-ASCII, a registered query holding `state` or `code`); matching table (exact, port added to a portless loopback, port changed on a ported loopback for each of the three hosts, `localhost` vs `127.0.0.1`, trailing slash, case of the path, query differs, https never port-relaxed, percent-encoding differs, the returned value is the requested URI); PKCE (RFC 7636 appendix B vector, lengths 42/43/128/129, a bad character, `plain`); resource (upper-case host accepted, default port dropped, trailing slash, fragment, query such as `?session=laptop`, another path, another host); public URL (https, http loopback, http other host, query, trailing slash dropped); client names (100 and 101 characters, a newline, U+0085, U+2028, U+202E, U+2066, U+200F, U+FEFF, a zero-width joiner, invalid UTF-8, a plain non-Latin name accepted); metadata goldens; CIMD ids (`:8443`, `/a/../b`, `/./x`, a query, no path); CIMD documents (`client_id` mismatch by one byte, missing `client_name`, a name with U+202E, `private_key_jwt`, not an object, a bad redirect); cache lifetime clamping; `AppendQuery` keeps a registered query and escapes `state`
- [x] run `go test -race -count=1 ./internal/oauth/... ./internal/wire/...` - must pass before task 2

### Task 2: Store tables

Commit: `feat(store): store oauth clients, codes, grants and tokens of the facade`

**Files:**
- Create: `internal/store/oauth.go`, `internal/store/oauth_test.go`
- Modify: `internal/store/schema_added.sql` (the tables, the indexes, the header comment), `internal/store/identity.go` (`handOver`, `RevokeTokensFor`, `RevokeTokensOf`, `RevokeToken`, `Handover.Grants`, `Login` beside `LoginWithCode`), `internal/store/retention.go` or `oauth.go` (`PruneOAuth`), `CLAUDE.md` (the `schema_added.sql` pitfall allows `CREATE INDEX IF NOT EXISTS`)

- [x] the four tables and their indexes per "Store"; the store calls listed there with their signatures, each with its transaction and its identity check
- [x] `RegisterClient` eviction at the cap (the least recently used client with no unexpired code and no live grant), `ErrClientLimit` when none qualifies
- [x] `ExchangeCode` in the order of "Token endpoint" (bindings before the reuse revocation); `Refresh` with the grace, the expiry move capped by the TTL, and the row bounds
- [x] `handOver` deletes the login's codes, grants and their tokens; `RevokeTokensFor` and `RevokeTokensOf` revoke the grants and delete the unused codes (and report the counts) in their transactions; `RevokeToken` revokes the grants pasted from the token
- [x] `PruneOAuth` per its rules
- [x] tests: a database of the previous build (no OAuth tables) opens and gets them empty; the client cap evicts the least recently used idle client and keeps one with a live grant or an unexpired code, `ErrClientLimit` when all have one; `LoginWithCode` with a new login, the same holder, another subject (the former holder's grants and codes deleted, counted in `Handover`); `IssueCode` for a login whose row changed subject meanwhile refuses; `ExchangeCode` each refusal of steps 1-4, an absent redirect URI accepted, a used code presented with a wrong verifier or client id changes nothing, a used code with the right bindings revokes the grant; the grant cap revoking the oldest; `Refresh` rotation (the grant's `expires` moves, capped by a TTL), a rotated token inside the grace revokes nothing, after it revokes the family, client mismatch revokes nothing, an expired grant, a grant past a `TokenTTL` lowered since its last rotation (refused, nothing changed); 100 rotations leave at most 10 rotated refresh rows and 10 live access rows, and a rotated token whose row that bound deleted is still reuse by its family (another client's request or an unknown family revokes nothing); a grant whose refresh token expired counts as not live (cap, `ListGrants`); `RevokeTokensOf` with a changed subject revokes nothing, with the right one deletes an approved unused code; `RevokeTokensFor` counts; the parent rule; `PruneOAuth` boundaries (just before and after each age)
- [x] run `go test -race -count=1 ./internal/store/...` - must pass before task 3

### Task 3: Configuration, discovery and the challenge

Commit: `feat(broker): serve the oauth metadata and challenge at /mcp`

**Files:**
- Create: `internal/broker/oauth.go`, `internal/broker/oauth_test.go`
- Modify: `internal/broker/config.go`, `config_test.go`, `http.go` (routes, `writeError` challenge per route), `mcp.go`, `service.go` (options), `internal/broker/testutil_test.go` (`withOAuth`), `internal/brokertest/brokertest.go` (`WithOAuth`), `cmd/peerbus/broker.go` (the start log), `cmd/peerbus/broker_test.go`

- [x] `PEERBUS_PUBLIC_URL` and `PEERBUS_OAUTH_CIMD` per "Configuration" (`Config.PublicURL`, `Config.DisableOAuthCIMD`, the facade on when the URL is set and `DisableMCP` is false), the fatal values, the start log line with its reason
- [x] the PRM and AS metadata routes (both PRM forms for a prefixed public URL), `no-store`, `405` for other methods
- [x] the `/mcp` `401` challenge (`resource_metadata`, `scope`, `error="invalid_token"` for a presented token) when the facade is on; `/v2` unchanged
- [x] `withOAuth(publicURL)` in `testutil_test.go`: an empty URL makes `newTestBroker` create `httptest.NewUnstartedServer`, take `http://<listener address>` as `PublicURL`, build the service, set the handler and start the server
- [x] `brokertest.WithOAuth()`: `start` listens first when the option is set (`net.Listen` before `broker.NewService`, the address kept for restarts as today) and builds the config from the listener's address
- [x] tests: config table (unset, URL alone, URL with `PEERBUS_MCP=off` (facade off, not fatal), `PEERBUS_OAUTH_CIMD` values and bad values, an http non-loopback URL, a URL with a query); metadata served byte for byte at each route for a root and a prefixed public URL, absent with the facade off (`not_found`); the challenge with no token, an unknown token and the facade off; `/v2` `401` still plain `Bearer`; a `brokertest` broker with `WithOAuth` serves its metadata at its own address before and after a restart
- [x] run `go test -race -count=1 ./internal/broker/... ./internal/brokertest/... ./cmd/peerbus/...` - must pass before task 4

### Task 4: Registration and client metadata documents (chunk A gate)

Commit: `feat(broker): register oauth clients and read client metadata documents`

**Files:**
- Create: `internal/broker/oauthclients.go`, `internal/broker/oauthclients_test.go`
- Modify: `internal/webhook/dial.go`, `policy.go` (`PublicOnly`, `Client.Get`), their tests, `internal/broker/service.go` (`WithCIMDClient`, an injected client for tests), `internal/broker/ratelimit.go` (the new limits)

- [x] `POST /oauth/register` per "Client registration": parsing, the answer, eviction at the cap (`503` when nothing can go), the rate limit, the log line
- [x] the CIMD lookup: the in-memory LRU (256, freshness from the cache headers), else the guarded fetch, the client id and document rules, the fetch limit; `PEERBUS_OAUTH_CIMD=off`
- [x] `webhook.PublicOnly()` and `Client.Get(ctx, url, maxBytes)` (no redirect, the size cap, the dialed-address check)
- [x] tests: registration happy path and each refusal (a `client_name` with U+202E refused), `token_endpoint_auth_method` answered `none`, unknown members not echoed, eviction at the cap, the limit (`429` with `Retry-After`); CIMD against a loopback document server through `WithCIMDClient` (fresh, cached, expired and refetched, `max-age` clamped, `no-store`, `client_id` mismatch, a `302`, over 16 KiB, a slow server, invalid JSON, the LRU evicting the least recently used of 257 documents); the default client refuses a loopback and a private address (a resolver that maps a name to `10.0.0.1` and to `127.0.0.1`); `PublicOnly` and `Get` unit tests in `webhook`
- [x] **chunk A gate**: `gofumpt -l .`, `go vet -tags e2e ./...`, `GOTOOLCHAIN=go1.26.0 golangci-lint run ./...`, `go test -race -count=1 ./...`, `make e2e`, `make cross` - must pass before task 5

### Task 5: The authorize request and the pages

Commit: `feat(broker): serve the oauth authorize page`

**Files:**
- Create: `internal/oauth/pages.go`, `internal/oauth/pages/*.tmpl`, `internal/oauth/pages_test.go`, `internal/broker/oauthpending.go`, `internal/broker/oauthpending_test.go`, `internal/broker/oauthauthorize.go`, `internal/broker/oauthauthorize_test.go`

- [x] the page templates and `Render` per "The pages" (layout, headers, the pages, escaping, `<bdi>`, the DCR and CIMD labels, the full redirect URI, the loopback note, the GitHub scope lines, the paste-form wording)
- [x] the pending map per "Pending authorization" (bounds, expiry and its extension, constant-time binding and CSRF checks, the transitions and the `polling` flag under its mutex), pruned by `Sweep`
- [x] `GET /oauth/authorize` per its check order: the error page for the first two (with the recovery hint for an unknown client), the error response after (a `302` for a loopback URI, the error page with a link for an https one); an omitted `redirect_uri` with one registered URI; the pending entry and its cookie; the choose page (GitHub form only with a device flow); `POST …/cancel` → `303` to `…/return`; `GET …/return`
- [x] tests (`newTestBroker` with `withOAuth`): every refusal of the check order (page or redirect, never a redirect before step 2; a duplicated `client_id` or `redirect_uri` is the page, another duplicate is the error response); a step-3 error with an https redirect URI answers the page with the link and no `302`, with a loopback one a `302`; an omitted `redirect_uri` with one and with two registered URIs; a `response_mode=fragment`; the redirect keeps a registered query; `state` passed through unchanged with characters that need escaping; `iss` present on every error response; a requested loopback port differing from the registered one is kept in the redirect; a `client_name` and a redirect path holding `<script>`, quotes and `&` render escaped and the name sits in `<bdi>` (parse the HTML and check text nodes); the page shows the full redirect URI, the DCR label, the CIMD host, and the `read:org` line only with an allowed org; the CSP and other headers on every page; the cookie attributes (`Secure` only for https, `Path` under a prefixed public URL); cancel answers a same-origin `303` and the return page carries the error redirect in its meta refresh and link; a POST without the cookie, with another entry's cookie, without or with a wrong CSRF field, cross-site (`Sec-Fetch-Site: cross-site` with no cookie) changes nothing; the pending cap and the authorize limit answer `temporarily_unavailable`; an expired entry; the static broker's choose page has no GitHub form
- [x] run `go test -race -count=1 ./internal/oauth/... ./internal/broker/...` - must pass before task 6

### Task 6: The Go OAuth client harness

Commit: `test(oauth): add an oauth client harness for the facade`

**Files:**
- Create: `internal/oauthtest/oauthtest.go`, `internal/oauthtest/oauthtest_test.go`
- Modify: `CLAUDE.md` (map: `internal/oauthtest`; testing conventions)

- [x] `oauthtest.Client`: `Discover(mcpURL)` from a `401` (parses the challenge, fetches the PRM, checks `resource` against the URL it requested, fetches the AS metadata at the RFC 8414 location of its issuer and checks `issuer` and `code_challenge_methods_supported`), `Register` (DCR) or `UseCIMD(documentURL)` with a loopback document server helper, `Authorize(ctx, how)` (PKCE S256, a random `state`, a cookie jar; drives the pages by parsing their forms and following same-origin `303`s; reads the done or return page's meta refresh target; `how` is `GitHub(approve func(userCode string))`, `Paste(token)` or `Cancel`; follows the target to a loopback listener of its own on a random port, checks `state` and `iss`), `Exchange`, `Refresh`, `Revoke`, `CallMCP(method)` (with a refresh on `401 invalid_token` when asked), and the misuse helpers (reuse a code, reuse a rotated refresh token, a wrong verifier, another resource, another redirect port, no `redirect_uri` at the authorize and the token request); every wait bounded; it imports `oauth` and `wire`, and no broker package
- [x] tests of the harness against a fake AS in its own package (a challenge without `resource_metadata` fails, a PRM `resource` that differs from the requested URL fails, an `issuer` mismatch fails, a missing `code_challenge_methods_supported` fails, a wrong `state` and a wrong `iss` on the redirect fail, a page form is found and posted with its CSRF field, the meta refresh target is followed)
- [x] run `go test -race -count=1 ./internal/oauthtest/...` - must pass before task 7

### Task 7: Signing in: the device flow and the token paste

Commit: `feat(broker): complete an oauth sign-in by github device flow or a pasted token`

**Files:**
- Modify: `internal/broker/auth.go` (`admit` takes a credential), `internal/broker/oauthauthorize.go`, `internal/broker/oauthauthorize_test.go`, `internal/broker/handover_test.go`

- [x] `POST …/github` and the wait page per "Completing a sign-in" and "The device-flow poll": `DeviceStart` with the shared limiter (a failure stays in `choose` with its notice), the expiry extension, one poll in flight per entry on a context a closed tab does not cancel, nothing held, `admit` with a code credential, the `denied`, expired-code, unreachable-GitHub and cancelled transitions; the `login` audit event
- [x] `POST …/token`: login tokens only, `hold`, `IssueCode` with the parent and the client name, the failure counts and the broker-wide failure limit, nothing echoed
- [x] the done page with the redirect URL (meta refresh, link, read-only field)
- [x] tests (GitHub broker with `githubfake` and the test clock, driven by `oauthtest`; the codes inspected through the store, no exchange yet): approve → done page with a code for that login; reloads before the approval do not poll GitHub more often than the interval (count the fake's token requests); a second load while a poll is in flight (a fake that blocks in `identify` until released) renders the wait page, and the approval still ends in `approved`; a GitHub `500` on a poll stays in `device` with the notice and a later poll completes; a request context cancelled during the poll does not lose the approval; `Deny` and `Expire` → choose page with the notice, start again works; a login outside the policy → `denied`, its return button leads to `access_denied` at the client's listener; two tabs completing at once yield one code; cancel during `device`; an approval after the entry expired stores no usable code; the entry outlives 15 minutes while its device code is live, and not past 30; a hand-over during the device flow (the login renamed to another account in the fake) → the code belongs to the new holder and the former holder's codes are gone; static broker: a static token, a `logout`-revoked token, a facade-shaped token (a `pbat_` string the store does not know) and garbage, five failures → `failed`; a pasted token's code carries the parent; the secret scan per "Testing Strategy": the code appears only in the done page and the delivered redirect, and no other page, log line or audit row holds it or the pasted token
- [x] run `go test -race -count=1 ./internal/broker/...` - must pass before task 8

### Task 8: The token endpoint

Commit: `feat(broker): exchange oauth codes and rotate refresh tokens`

**Files:**
- Create: `internal/broker/oauthtoken.go`, `internal/broker/oauthtoken_test.go`
- Modify: `internal/broker/auth.go` (`grantUsable`, the `check` callback), `internal/broker/oauthauthorize.go` (the pending entry moves to `used`), `internal/broker/audit.go` (`oauth_grant`, `oauth_revoke` with the reasons `code_reuse`, `refresh_reuse` and `superseded`), `internal/broker/ratelimit.go`

- [x] `POST /oauth/token` per "Token endpoint": both grant types, the lock, the transactions with the `check` callback, the clients table never read, `TouchClient` after an exchange, the answer headers, the broker limit with refunds, the Basic refusal, the error shapes
- [x] `grantUsable` per "Grants and tokens" (used here by the exchange and the refresh; Task 9 uses it at `/mcp`)
- [x] the `oauth_grant` event; the `oauth_revoke` event for the revocations this task carries out; the pending entry moves to `used`
- [x] tests (driven by `oauthtest`): exchange happy path (the answer's shape and headers); every refusal of steps 1-4 (wrong verifier, wrong redirect URI by one character and by port, another client id, resource mismatch, expired code by the clock, a code of a login that changed hands, a denied login with the code still unused after); an exchange without `redirect_uri` succeeds; code reuse with the right bindings → `invalid_grant`, the grant revoked and an `oauth_revoke` row with `code_reuse`; code reuse with a wrong verifier or another client id → `invalid_grant` and the grant still live; refresh rotation (the new pair works at the token endpoint, the grant's expiry moved); two refreshes of one token inside 30 seconds → one pair and one `invalid_grant`, the grant live; the rotated token again after the grace → family revoked and `refresh_reuse` audited; refresh by another client id revokes nothing; a denied login: refresh `invalid_grant` with nothing changed, allowed again → the same refresh token works; a CIMD client with `no-store`: the clock past its freshness and a sweep between authorize and exchange, and the exchange still succeeds; a DCR client evicted after its grant was made still refreshes; the grant cap with `superseded`; the limit answers `429` after 300 failures and successes do not count; the secret scan: tokens only in the successful token answers, the code only where Task 7 allows it, nothing in errors, logs or audit rows
- [x] run `go test -race -count=1 ./internal/broker/...` - must pass before task 9

### Task 9: Facade tokens at /mcp and their webhooks

Commit: `feat(broker): accept facade tokens at /mcp and bind webhooks to their grant`

**Files:**
- Create: `internal/broker/oauthauth.go`, `internal/broker/oauthauth_test.go`
- Modify: `internal/broker/auth.go` (`recheck` for a grant, the `/v2` refusal), `internal/broker/service.go` (`Caller.Grant`), `internal/broker/mcp.go`, `internal/broker/webhook.go` (`ownerOf` in `WebhookSet` and `loadWebhooks`, the inactive case), `internal/broker/deliverer.go`

- [x] `authenticateMCP` and `recheck` per "Grants and tokens", both through `grantUsable`; `/v2` refuses facade tokens with the message naming `/mcp`; `serveMCP` uses `authenticateMCP`; the facade off makes a facade token unknown
- [x] `ownerOf`: a webhook set through a facade token stores `oauth:<grant id>`; `loadWebhooks` rebuilds the owner with it; the worker holds the grant; a broker with the facade off leaves such a webhook inactive
- [x] tests (driven by `oauthtest`): a `/mcp` `tools/list` and `bus_peers` with the access token; the earlier access token still works after a refresh until its own expiry; access token expiry by the clock → `401` with `error="invalid_token"`; an access token that expires, or a token revoked, between the check before the body and a tool call's hold → the whole request `401` with the challenge when it is the first hold of the request (classic and stateless shapes, a batch whose first member is refused; a policy deny there `403`), and `oauthtest.CallMCP` refreshes on it; a refusal after a hold was granted → a `200` batch, the members that ran keep their replies, the rest in-band `unauthorized` or `forbidden` and not run, and a `bus_subscribe` from the end before the refusal is kept, so a later drain gets what arrived meanwhile; a denied login → `/mcp` `403`, allowed again → works; another provider (the broker restarted with the other provider) → `401`, nothing revoked; a changed public URL (restart with another `withOAuth` URL) → `401`; a restart without the public URL → `401`; the facade token at `/v2/auth/whoami` and `/v2/pull` → `401` with the message; a login token at `/mcp` still works; a facade access token pasted on the authorize page is refused with the notice and counts a failure; a webhook set through a facade token delivers after a refresh, delivers after a broker restart (`newTestBroker` with the previous broker), stays inactive after a restart without the public URL and comes back with it, and is disabled after the grant is revoked; the secret scan of Task 8 over every `/mcp` answer and log line
- [x] run `go test -race -count=1 ./internal/broker/...` - must pass before task 10

### Task 10: Revocation paths and the whole flow (chunk B gate)

Commit: `feat(broker): revoke facade grants with their login, the client and the re-check`

**Files:**
- Create: `internal/integration/oauth_flow_test.go`
- Modify: `internal/broker/oauthtoken.go` (`/oauth/revoke`), `internal/broker/auth.go` (`Logout`), `internal/broker/sweeper.go` (`PruneOAuth`, the CIMD cache, the re-check), `internal/broker/audit.go` (`recordHandover`), `cmd/peerbus/token.go`, `cmd/peerbus/token_test.go`, the broker tests

- [x] `/oauth/revoke` per "Revocation"; `Logout` revokes the grants pasted from the token in its transaction; the re-check revokes grants and deletes unused codes, and the hand-over counts grants; `Sweep` runs `PruneOAuth` and prunes the CIMD cache (the pending map since Task 5)
- [x] `peerbus token list` grant lines (the name through `framing.Field`) and `token revoke` grant and code counts
- [x] tests, permanent paths: each permanent row of the "Revocation" table ends the grant (the next `/mcp` call `401`, the next refresh `invalid_grant`) with its audit reason (none for `token revoke`); `/oauth/revoke` with an unknown token and another client's token answers `200` and revokes nothing; the re-check with `githubfake.RemoveFromOrg` and with a renamed account revokes the facade grants of the account only; a code approved before a re-check that removes the account cannot be exchanged after it (`invalid_grant`); a static token removed from the configuration ends its pasted grants at the start that reads it (revoked `parent_gone`, audited, no sweep needed, and putting the token back brings nothing back), and one moved to another login does the same in the store
- [x] tests, temporary refusals: the policy deny and the provider switch refuse every use with the status of "Revocation", write no audit row, revoke nothing, and restore the grant when lifted or switched back; `token list` output golden with a client name the store holds with a control character written directly into the row
- [x] `internal/integration/oauth_flow_test.go` against `brokertest` with `WithOAuth` and `WithGitHub`: discovery from a `401`, DCR, authorize with PKCE, the device approval through `githubfake`, the exchange, a `/mcp` `bus_peers`, a refresh, reuse detection, revocation by `/oauth/revoke`, by `logout` of a pasted parent and by the re-check; the same with CIMD from a loopback document server; the static broker with the paste; a host that configured `/mcp?session=laptop` (the outcome recorded: the discovery check refuses it, or `invalid_target`)
- [x] **chunk B gate**: `gofumpt -l .`, `go vet -tags e2e ./...`, `GOTOOLCHAIN=go1.26.0 golangci-lint run ./...`, `go test -race -count=1 ./...`, `make e2e`, `make cross` - must pass before task 11

### Task 11: CLI: login --paste and mcp-config remote --oauth

Commit: `feat(cli): paste a token or a sign-in address into login and print an oauth remote entry`

**Files:**
- Modify: `internal/cli/auth.go`, `internal/cli/auth_test.go`, `internal/cli/mcpconfig.go`, `internal/cli/mcpconfig_test.go`, `internal/cli/cli.go` (usage lines), `internal/cli/testdata/mcp-config/remote-oauth.golden`

- [x] `login --paste` per "`peerbus login --paste`": one line, the redirect-URL rule, the loopback-only GET (dialed address checked), the local refusal of other URL-shaped lines, the messages and exit codes, the token path shared with `--token-stdin`, the flag exclusions, the usage line; no parse error printed
- [x] `mcp-config remote --oauth` per its section, with the stderr note and the golden
- [x] tests: a token line (with CR/LF and spaces) stored as `--token-stdin` stores it; a 4097-byte line refused; a redirect URL delivered to an `httptest` listener on 127.0.0.1 (the request path and query arrive byte for byte), `localhost` and `[::1]` (skipped when the host has no IPv6 loopback); a URL with `error=access_denied` delivered; a listener answering `500`, a closed port, a `302` not followed; `https://127.0.0.1:…/cb?code=x`, `http://broker.example/cb?code=x`, a loopback URL without a port, one with only `state`, and `http://127.0.0.1:99999/%zz?code=x` (does not parse) all exit 2 with the fixed message and reach no broker (a test broker that records requests sees none); a host name that resolves to a non-loopback address refused before connecting (injected resolver); stdout and stderr never hold the code or the token, malformed URLs included; exclusions exit 2; `TestUsageNamesEveryFlag` and `Commands()` include `--paste` and `--oauth`; `--oauth` with `claude` exits 2
- [x] run `go test -race -count=1 ./internal/cli/... ./cmd/peerbus/...` - must pass before task 12

### Task 12: Parity rows and e2e

Commit: `test(oauth): run the remote parity scenarios and the real binary on facade tokens`

**Files:**
- Modify: `internal/integration/remote_drivers_test.go`, `internal/integration/parity_test.go`, `internal/integration/push_scenarios_test.go`, `internal/integration/harness_test.go`, `e2e/harness_test.go`
- Create: `e2e/oauth_test.go`

- [x] OAuth variants of the classic and the stateless remote MCP factories whose token comes from `oauthtest` (paste of the scenario login's token on a static broker, the broker started with `WithOAuth`) and that refresh on `401 invalid_token` before they retry, as a real host does, so the fixtures that move the clock by hours keep working
  - ➕ review: only the rows with an OAuth surface start the broker with `WithOAuth` (`facadeFor`, checked by `wantFacade`); every other row, the login-token `/mcp` and webhook rows among them, runs with the facade off, as the default deployment does
- [x] one classification of the remote surfaces shared by every list: a helper (for example `isRemote(factory)` and `remoteSendsUnsigned(factory)`) replaces the comparisons by factory name in `parity_test.go` (the unsigned-only skip, `brokerChecked`) and in `push_scenarios_test.go` (the remote scenarios), and the OAuth variants are added to `matrixReceivers`, `matrixSenders` and each remote scenario's factory list
- [x] e2e with the real binary: `serve` with `PEERBUS_PUBLIC_URL=http://127.0.0.1:<port>` and static tokens: `oauthtest` paste flow, `/mcp` calls, refresh, reuse detection, `/oauth/revoke`; `serve` with the GitHub provider against `githubfake` (`PEERBUS_GITHUB_URL`, `PEERBUS_GITHUB_API_URL`): the device approval flow; `peerbus login --paste` delivering the done page's URL to `oauthtest`'s loopback listener (fallback (c)), the client then exchanging the code; `mcp-config remote --oauth` output; the start log lines `oauth on` and `oauth off` (no public URL; `PEERBUS_MCP=off`); a facade token refused by `peerbus status` (`/v2`)
- [x] run `go test -race -count=1 ./internal/integration/... && go test -tags e2e -race -count=1 -run 'OAuth' ./e2e/...` - must pass before task 13

### Task 13: Documentation

Commit: `docs: document the oauth facade of the remote mcp`

**Files:**
- Modify: `docs/wire-protocol.md`, `docs/integrations/remote-mcp.md`, `docs/integrations/cli.md`, `README.md`, `CLAUDE.md`, `SECURITY.md`, `deploy/compose.yml`, `skills/peerbus-setup/SKILL.md`, `skills/peerbus/SKILL.md` (only if it names remote MCP auth)

- [x] `wire-protocol.md`: a new section 18 "OAuth for the remote MCP" (configuration, every endpoint with request and answer shapes and examples from the goldens (Task 14 replaces them with answers recorded from a real broker), the challenge, the pages and their states, the redirect rules (loopback ports, the error response before a user action), the code and the tokens, rotation, the grace and reuse, revocation (permanent and temporary), the limits, the errors, the spec revisions it follows with the URLs); section 1 (the routes outside the `/v2` rules), 7 (the `/mcp` challenge; the session header with OAuth), 8 (table rows), 12 (facade grants: what ends them), 13 (the OAuth limits), 17 (the auth bullet: a facade access token or a login token; `/v2` refuses facade tokens)
- [x] `remote-mcp.md`: "Sign in with OAuth" (enable on the broker: `PEERBUS_PUBLIC_URL`; Claude Code: `claude mcp add --transport http peerbus <url> --header "X-Peerbus-Session: laptop"`, then `/mcp` Authenticate or `claude mcp login peerbus`, `--no-browser` over SSH; `mcp-config remote --oauth`; the session as a header, not `?session=`, with OAuth); the three fallbacks, with where a token for fallback (b) comes from (`credentials.json`, `PEERBUS_TOKEN`, a static token: no command prints one); a stale client id ("unknown client" page: clear the sign-in in the host and sign in again); headless on bearer tokens (`login --start/--finish`, static, `mcp-config remote`); the proxy lines for a prefix mount (the host-root AS metadata route required, the root PRM form optional); browser-based clients unsupported (no CORS); the CIMD egress and `PEERBUS_OAUTH_CIMD`; what the page shows and why it asks every time
- [x] README: broker configuration rows; the security model gains "OAuth for the remote MCP" (audience `/mcp`, hashed storage, rotation, the grace and reuse, the consent page, no automatic redirect to an https client before a user action, the device-flow phishing limit: a user who types a code someone else started gives that person a grant, as with `peerbus login`; CIMD fetches are outbound requests to public addresses chosen by whoever opens the authorize URL, bounded and switchable); Known limits (pending sign-ins and cached CIMD documents do not survive a restart; whole-broker limits; a user cannot list or revoke their own grants (the client, the operator, a logout of the pasted token or the re-check can); revoking the OAuth app on github.com does not touch broker grants; browser-based MCP clients unsupported; no OpenID discovery until plan 6)
- [x] `cli.md`: `login --paste`, `mcp-config remote --oauth`; `SECURITY.md`: the facade in the threat model, the two grant limits of the Known limits; `deploy/compose.yml`: `PEERBUS_PUBLIC_URL` commented example
- [x] `CLAUDE.md`: the map (`internal/oauth`, `internal/oauthtest`, the broker files, `internal/store/oauth.go`), the import graph, the env vars (`PEERBUS_PUBLIC_URL`, `PEERBUS_OAUTH_CIMD`), invariants: "facade tokens have the audience `/mcp`: `/v2` refuses them, `/mcp` takes them and login tokens"; "a code, a grant and its tokens are bound to the account: issued under `admit` or a hold, exchanged and refreshed under the read side of `Service.holders` with the provider and subject checked in the transaction, deleted on a hand-over"; "`grantUsable` is the one check of a grant: `/mcp`, `recheck`, the refresh and a webhook owner"; "a rotated refresh token presented again after the grace revokes its grant; a reused code revokes only after its bindings and verifier passed"; "the token and revoke endpoints never read the client table"; "no token, code, verifier, `state` or client-chosen string in a log, an audit row or an error; no `url.Parse` error of such a value printed"; "the authorize page redirects only to a matched registered `redirect_uri`, automatically before a user action only to a loopback one, and every form POST answers a same-origin `303`"; "no network call (GitHub, a CIMD fetch) under a hold"; "the broker learns its URL from `PEERBUS_PUBLIC_URL` only"; `admit`'s invariant names the code credential; pitfalls (the page has no script; html/template only; client names refused with Cc or Cf, rendered in `<bdi>`; the `oauth:<grant>` webhook owner through `ownerOf`; broker tests use `withOAuth`, never `brokertest`; the secret scans allow the intended occurrences only)
- [x] setup skill section 9: the OAuth way (`mcp-config remote --session <name> --oauth`, then the host signs in) when the user says the broker's operator set `PEERBUS_PUBLIC_URL`, or tried first with the token way as the fallback when the host reports that it cannot sign in; the token way for headless; `login --paste` in section 2 for a token pasted on one line; only commands, flags and variables that exist (the skill names the broker setting without its variable name, because the skills drift test allows client variables only; `skills/peerbus/SKILL.md` names no remote MCP auth and is unchanged)
- [x] run `go test -race -count=1 ./cmd/peerbus/... ./internal/claudeplugin/... && make deploy-validate` (the skills drift check; `go generate ./...` changes nothing)

### Task 14: Verify acceptance criteria (chunk C gate)

Commit: `docs(plans): complete the oauth facade plan`

**Files:**
- Modify: `docs/plans/20261221-peerbus-v2-oauth.md` (results of the checks), `docs/wire-protocol.md` (section 18 examples), `internal/oauth/testdata/*.golden` if a shape changed, and whatever a check shows to be wrong

- [x] every Overview item and every security requirement has code and a test that fails when it breaks (each task broke its own behaviour once when it added the test); write the mapping here: redirect match with loopback ports on both sides (`MatchRedirect` tests, Task 5 and Task 8 port rows); no automatic error redirect to https before a user action (Task 5); the same-origin hop of every POST (Task 5); PKCE S256 required; `state` passed through; codes single-use, 5 minutes, bound to client, redirect URI, challenge and resource, reuse revoking only after the bindings passed; CSRF on every form; no secret in logs, audit or errors (the scans of Tasks 7-9, with their allowed occurrences); the audit of issuance and revocation; the rate limits; bounded clients (eviction), CIMD documents, pending authorizations, grants and rows per grant, with sweeping; the resource refusal; client names refused with Cc and Cf, `<bdi>`, HTML escaping; `/v2` refusal; the refresh grace and reuse revoking the family; grant expiry with the last refresh token; each permanent revocation path and each temporary refusal; the re-check and an approved code; webhooks owned by a grant across a restart
  - ➕ the mapping (test names in `internal/broker` unless a path is given):
    - loopback ports on both sides: `internal/oauth` `TestMatchRedirect` (a port added to, changed on or dropped from `localhost`, `127.0.0.1` and `[::1]` matches; `https` never relaxes), `TestAuthorize_ErrorResponsesToALoopbackRedirect` ("a requested port is kept", "a registered query stays"), `TestToken_RefusalsOfTheExchangeSteps` ("redirect URI on another port"), `internal/store` `TestExchangeCodeRefusals` ("another port"); every `oauthtest` flow registers `http://127.0.0.1/callback` and authorizes on the listener's port
    - no automatic error redirect to https: `TestAuthorize_ErrorToAnHTTPSRedirectIsAPage`, `TestAuthorize_ErrorPagesBeforeTheClientIsTrusted`; the loopback `302` in `TestAuthorize_ErrorResponsesToALoopbackRedirect`
    - the same-origin `303` of every POST: `TestAuthorize_Cancel` (cancel), ➕ `mustSeeWait` in `oauthsignin_test.go`, which every `/oauth/authorize/github` and `/oauth/authorize/token` post of the sign-in tests now goes through (added here: before, only the status was checked; broken once by a `Location` on another origin)
    - PKCE S256: `internal/oauth` `TestS256Vector`, `TestPKCELengthsAndCharacters`, `TestAuthorizeValidate` ("plain"); `TestAuthorize_ErrorResponsesToALoopbackRedirect` ("no pkce method", "plain pkce", "short challenge"); `TestToken_RefusalsOfTheExchangeSteps` ("wrong verifier"); `internal/store` `TestExchangeCodeRefusals`
    - `state`: `TestAuthorize_ErrorResponsesToALoopbackRedirect` ("state that needs escaping", "no state", "state too long"), `TestAuthorize_WaitPagesOfEveryState`, `TestSignIn_SecretsOnlyWhereIntended`, `internal/oauthtest` `TestAuthorizeChecksStateAndIss`
    - codes: `TestToken_CodeReuse` (single use, the grant revoked, `code_reuse` audited), `TestToken_CodeReuseWithOtherBindingsRevokesNothing`, `TestToken_RefusalsOfTheExchangeSteps` (client, redirect URI, verifier, resource; the code stays unused), `TestToken_ExpiredCode`; `internal/store` `TestExchangeCodeRefusals`, `TestExchangeCodeReuse`; ➕ `TestOAuthLimitsAreTheDocumentedOnes` pins the 5 minutes (added here: the other tests use the constant)
    - CSRF: `TestAuthorize_FormPostsNeedTheBrowserAndTheField`, now over all three forms (➕ `/github` and `/token` added here; broken once by skipping the field check on `/token`), `TestPending_CreateAndLookup`, `TestAuthorize_ChoosePage` (cookie flags), `TestAuthorize_CookieOfAnHTTPSPrefixedBroker`
    - no secret in logs, audit or errors: `TestMCPFacade_Secrets`, `TestToken_Secrets`, `TestRevoke_Secrets`, `TestSignIn_SecretsOnlyWhereIntended` (the code only on the done page and in the client's redirect), `internal/oauth` `TestErrorsNeverQuoteTheirInput`, `TestRegister_Refusals`
    - audit: `TestToken_ExchangeAnswer` (`oauth_grant`); `oauth_revoke` in `TestRevoke_Endpoint` (client), `TestToken_CodeReuse`, `TestToken_RotatedTokenAfterTheGraceRevokesTheFamily`, `TestToken_GrantCapSupersedesTheOldest`, `TestRevocation_LogoutOfThePastedToken`, `TestRevocation_Recheck`, `TestRevocation_HandOver`, `TestRevocation_StaticTokenRemoved`; `cmd/peerbus` `TestTokenRevoke_Grants` (no row)
    - rate limits: `TestRegister_RateLimit`, `TestAuthorize_Limits`, `TestCIMD_FetchLimit`, `TestSignIn_RefusedTokensCountAndFailTheEntry`, `TestSignIn_BrokerWideFailureLimit`, `TestSignIn_PollsNoMoreOftenThanTheInterval`, `TestToken_FailureLimit`, `TestRevoke_RateLimit`
    - bounds and sweeping: `TestRegister_Eviction` and `internal/store` `TestRegisterClientEvictsTheLeastRecentlyUsedIdleClient`, `TestRegisterClientKeepsClientsInUse`, `TestPruneOAuthClients`; `TestCIMD_CacheEvictsTheLeastRecentlyUsed`, `TestDocumentCache_Prune`, ➕ `TestSweep_PrunesTheCIMDCache` (added here: nothing checked that `Sweep` prunes the cache; broken once by dropping the call); `TestPending_Cap`, `TestPending_Sweep`, `TestPending_Extend`, `TestAuthorize_Expiry`; `TestToken_GrantCapSupersedesTheOldest`, `internal/store` `TestGrantCapRevokesTheOldest`, `TestRefreshKeepsFewRows`; ➕ `TestToken_GrantKeepsItsNewestRows` (added here: the broker passes 10 and 10 to the store; broken once by passing 11) and `TestOAuthLimitsAreTheDocumentedOnes` (50 grants, 1000 clients, 256 documents, 1000 pending, the lifetimes); `TestSweep_OAuthRows`, `TestSweep_StoreFailure`, `internal/store` `TestPruneOAuthCodes`, `TestPruneOAuthGrantsAndTokens`, `TestPruneOAuthRevokesGrantsOfAGoneParent`
    - resource refusal: `TestAuthorize_ErrorResponsesToALoopbackRedirect` ("another resource"), `TestToken_RefusalsOfTheExchangeSteps` ("another resource"), `TestToken_RefreshByAnotherClientRevokesNothing`, `internal/oauth` `TestCanonicalResource`, `TestResourceComparison`
    - client names: `internal/oauth` `TestValidClientName` (Cc and Cf rows), `TestParseClientDocument` (U+202E), `TestRegister_Refusals` (bidi override, newline); `<bdi>` in `TestAuthorize_ChoosePage`; escaping in `TestAuthorize_PagesNameTheClientHonestly` and `internal/oauth` `TestRender_ChooseEscapesClientValues`
    - `/v2` refusal: `TestMCPFacade_V2RefusesFacadeTokens`, `e2e` `TestOAuthStaticPaste`
    - refresh grace and reuse: `TestToken_TwoRefreshesOfOneTokenInsideTheGrace`, `TestToken_RotatedTokenAfterTheGraceRevokesTheFamily`, `internal/store` `TestRefreshReuse`; the 30 s pinned by `TestOAuthLimitsAreTheDocumentedOnes`
    - grant expiry with the last refresh token: `TestToken_RefreshRotation`, `TestToken_RefreshTokenExpires`, `TestToken_TokenTTLCapsTheGrant`, `internal/store` `TestRefreshRotates`, `TestExpiredGrantsAreNotLive`
    - permanent revocations: `TestRevoke_Endpoint`, `TestRevocation_LogoutOfThePastedToken`, `cmd/peerbus` `TestTokenRevoke_Grants`, `TestRevocation_Recheck`, `TestRevocation_RecheckRenamedAccount`, `TestRevocation_HandOver`, `TestSignIn_HandOverDuringDeviceFlow`, `TestRevocation_StaticTokenRemoved`, end to end `internal/integration` `TestOAuthFlow_Revocation`; temporary refusals: `TestRevocation_TemporaryRefusals` (policy deny, provider switch), `TestMCPFacade_DeniedLogin`, `TestToken_RefreshOfADeniedLoginChangesNothing`, `TestMCPFacade_Restarts` (another provider, another public URL, no public URL)
    - the re-check and an approved code: `TestRevocation_Recheck`, `internal/store` `TestRevokeTokensOfChecksTheAccount`
    - webhooks of a grant across a restart: `TestMCPFacade_WebhookAcrossRestarts`, `TestMCPFacade_WebhookOwnedByTheGrant`, `TestMCPFacade_WebhookDisabledWithItsGrant`
    - discovery, registration, CLI and parity (the Overview items): `TestMCPChallenge`, `TestOAuthMetadata_*`, `internal/oauth` `TestMetadataGoldens`; `TestRegister`, `TestCIMD_Fetch`, `TestCIMD_Refusals`, `internal/oauth` `TestCacheLifetime`, `internal/integration` `TestOAuthFlow_CIMD`; `internal/cli` `TestPaste*`, `TestMCPConfigRemoteOAuth`, `e2e` `TestOAuthLoginPasteDeliversTheRedirect`, `TestOAuthMCPConfigRemote`; `internal/integration` `TestParityMatrix` with the OAuth factories, `TestPushScenarioOAuthDriverRefreshesAnExpiredToken`
- [x] hand checks on the development machine, everything started stopped and removed afterwards; record each result here without home paths:
  - setup: `make build`; `export PEERBUS_CONFIG_DIR=$(mktemp -d)`; a broker on `127.0.0.1:47991` with `PEERBUS_STATIC_TOKENS=alice:…` (token from `/dev/urandom`), `PEERBUS_PUBLIC_URL=http://127.0.0.1:47991`, `PEERBUS_DB` in a temp dir, in the background; `bin/peerbus login --url http://127.0.0.1:47991 --token-stdin` as alice
  - curl walk-through and the spec examples (this replaces a separate recording step): `curl -si -X POST http://127.0.0.1:47991/mcp` shows the challenge; the two metadata documents; a DCR registration; an authorize error for a loopback client (`302`) and for an https client (the page with its link); then the page flow with a cookie jar (`curl -c/-b`), the paste form with alice's token, the done page's URL, the exchange with a verifier made by `openssl`, a `tools/list`, a refresh and a reuse after the grace; record the answers with tokens and codes replaced by placeholders into section 18 of `docs/wire-protocol.md`, and check each against the goldens
  - headless browser: drive the authorize page with Playwright in headless Chromium (the `playwright-cli` tool, or the Playwright test runner from a temp directory), with a loopback listener of `oauthtest` (or a small `nc`/Python listener) as the client's callback: the choose page renders (screenshot), the paste of alice's token reaches the done page, its meta refresh reaches the listener with `code`, `state` and `iss`; then a new sign-in cancelled: the return page's meta refresh reaches the listener with `access_denied`; record the browser console (no CSP violation expected on any step, which settles nothing about `form-action` on redirects because the design no longer sends a POST to another origin); with a GitHub broker against `githubfake` (run from a test binary or the e2e helper), the wait page refreshes itself and reaches the done page after the fake approves; record whether the `SameSite=Strict` cookie came back on every step
  - a real third-party OAuth client: the MCP TypeScript SDK's example OAuth client (the `simpleOAuthClient` example of `modelcontextprotocol/typescript-sdk`, from a temp clone, run with `npx tsx`), pointed at `http://127.0.0.1:47991/mcp`; it prints the authorization URL and waits on its loopback callback; do the browser part with curl or Playwright and deliver the done page's URL with `bin/peerbus login --paste` (fallback (c)); the client lists the tools. If that example cannot run here, use the MCP Inspector CLI or record why neither ran and move the check to Post-Completion
  - Claude Code: `claude mcp add --transport http pbhc http://127.0.0.1:47991/mcp --header "X-Peerbus-Session: hc" --scope local` in a temp project; `claude mcp login pbhc --no-browser` inside `tmux` (it needs a terminal): capture the printed URL, record whether it registered by DCR or CIMD (broker log), the `redirect_uri` it registered and the one it requested (host and whether a port is registered), do the browser part with curl, `tmux send-keys` the done page's URL at its prompt; then `claude -p --permission-mode default --allowedTools mcp__pbhc__bus_peers "Call bus_peers and report self"` returns `alice/hc`; then `claude mcp logout pbhc` and record whether the broker saw a `/oauth/revoke`; `claude mcp login pbhc --no-browser` again and record whether it reused the client id with a new port (and that the port-agnostic match took it); then delete its client row (`sqlite3` on the broker's database with the broker stopped, then start it again), log in once more and record whether Claude Code registered again by itself or stopped at the unknown-client page (and whether the page's hint was enough); if `claude mcp login` cannot be driven this way, record what happened and put the exact interactive steps in Post-Completion
  - the GitHub device flow on the page against `githubfake` is covered by `e2e/oauth_test.go`: run it with `-v` and record the lines
  - cleanup: `claude mcp remove pbhc --scope local`, stop the broker, the listener and the example client, remove the temp directories and the clone; nothing listens on 47991
  - ➕ results (2026-12-22, the binary of this branch, Linux):
    - setup: a static broker on `127.0.0.1:47991` with `PEERBUS_PUBLIC_URL=http://127.0.0.1:47991` and the database in a temp dir logged `oauth on issuer=http://127.0.0.1:47991`; `peerbus login --token-stdin` stored alice in a temp config dir
    - curl: `POST /mcp` without a token is `401` with `WWW-Authenticate: Bearer resource_metadata="http://127.0.0.1:47991/.well-known/oauth-protected-resource/mcp", scope="bus"`, and an unknown `pbat_` token adds `error="invalid_token"`. Both metadata documents are byte-identical to `prm.golden` and `as.golden` once the issuer is replaced by `https://broker.example`. DCR answered `201` with the shape of section 18.4 (`application_type` echoed, no secret). A loopback client registered on port 33418 and requested on 51234 with `code_challenge_method=plain` got a `302` to `http://localhost:51234/callback?error=invalid_request&error_description=code_challenge_method+must+be+S256&iss=…&state=xyz` (the port-agnostic match took the other port); an `https` client with `response_type=token` got the `400` page with the client in `<bdi>`, the host in `<strong>`, the URI in `<code>` and a "Return to client.example" link carrying `error`, `state` and `iss`; an unknown `pbcl_` id got the `400` page. The page flow with a cookie jar: the choose page set `peerbus_oauth_<id>; Path=/oauth/; Max-Age=1800; HttpOnly; SameSite=Strict` under the CSP of section 18.5, the paste of alice's token answered `303` to `/oauth/authorize/wait?p=<id>`, the done page carried the redirect in the meta refresh, the Continue link and the read-only field. The exchange (verifier from `openssl rand`, challenge by `openssl dgst -sha256`) answered `{"access_token":"pbat_<43>","token_type":"Bearer","expires_in":3600,"refresh_token":"pbrt_<43>","scope":"bus"}` with `Pragma: no-cache`; reusing the code answered `invalid_grant` and revoked the grant (`reason=code_reuse` in the log, its access token then `401`). On a second grant `tools/list` listed the 13 tools, `bus_peers` returned `self` `alice/hc`, `/v2/auth/whoami` with the facade token was `401` "this token was issued for the remote MCP (/mcp) only: use a login token here", a refresh rotated the pair, the old refresh token inside the grace was `invalid_grant` with the new access token still working, and the old one again 32 s after the rotation was `invalid_grant` and revoked the family (`reason=refresh_reuse`; the newest access token `401 invalid_token`, the newest refresh token `invalid_grant`). The broker log named client ids, grant ids and logins only: no `pbac_`, `pbat_` or `pbrt_` string and not alice's token. The answers went into section 18 of `docs/wire-protocol.md` (the challenges, the authorize redirects, the refresh, the `invalid_grant` body, the `/v2` message)
    - headless browser: Playwright 1.66 from a temp Node project, run with the cached headless Chromium (build 1248) through `executablePath` (`playwright-cli` is not installed here and nothing was installed globally), a Python loopback listener on a free port as the callback, a DCR client registered with `http://127.0.0.1/callback` (no port) and the name `Playwright Check <b>&amp;`. Static broker: the choose page rendered (screenshot: the name shown literally inside `<bdi>` with "(name chosen by the client, not verified)", "returns to 127.0.0.1:<port>" with the full URI, the loopback note, the token field, "Use this token" and "Cancel and go back"), the paste reached the done page (screenshot: "Signed in as alice", Continue, the note naming Claude Code's prompt and `peerbus login --paste`, the read-only field), and its 3-second meta refresh reached the listener with `code`, `iss` and `state=pw-state-1`. A new sign-in cancelled went through the `303` to the return page, whose 0-second meta refresh reached the listener with `error=access_denied`, `error_description`, `iss` and `state=pw-state-2`. GitHub broker against `githubfake` (served for the run by a throwaway test of `internal/identity/githubfake`, deleted afterwards): the choose page added "Sign in with GitHub" and the `read:org` line (screenshot), the POST went to the wait page (screenshot: the 9-character user code, the fake's `/login/device` link, "checks again every 5 seconds", meta refresh 5), the fake approved alice, and the next self-refresh showed the done page and reached the listener with `code`, `iss` and `state`; the broker logged `github login admitted login=alice via=org:example-org`. Console: no message and no CSP violation on any step of either run. The `SameSite=Strict` cookie came back on every request after the first: each POST and each wait or return page load carried it, with `Sec-Fetch-Site: same-origin`. Screenshots stayed in the temp directory and were deleted with it
    - a real third-party client: the `simpleOAuthClient` example of `modelcontextprotocol/typescript-sdk` (`main` of 2026-12-18) from a temp clone, dependencies installed by `npx pnpm` into the clone with its store in a temp dir and install scripts off, the `@modelcontextprotocol/client` workspace package built there, run with `npx tsx simpleOAuthClient.ts http://127.0.0.1:47991/mcp`. It discovered from the `401`, registered by DCR (asking `token_endpoint_auth_method: client_secret_post`, answered `none`, and it went on as a public client) with `http://127.0.0.1:8090/callback` (its fixed port), sent `scope=bus` and `resource` and **no `state`**, and printed the authorization URL. The browser part ran with curl and the token paste; the done page's URL went through `peerbus login --paste` ("delivered the sign-in to the client on localhost:8090 (HTTP 200)"); the client took `code` and `iss` (it checks `iss`), exchanged the code, reconnected and listed the 13 tools. Its `open` call ran the package's own `xdg-open`, which handed the URL to the machine's URL opener; that process was stopped
    - Claude Code: ⚠️ not run in this pass (out of scope: no `claude mcp add/login/logout/remove`, no `claude -p`, nothing written to Claude Code's configuration). The exact interactive steps moved to Post-Completion ("Claude Code hand check"); the facts under "Claude Code as an OAuth client" come from its documentation and are marked unverified
    - `go test -tags e2e -race -count=1 -v -run TestOAuth ./e2e/`: `TestOAuthStaticPaste`, `TestOAuthGitHubDeviceFlow`, `TestOAuthLoginPasteDeliversTheRedirect`, `TestOAuthMCPConfigRemote` and `TestOAuthStartLog` (`on`, `no_public_url`, `the_remote_mcp_is_off`) PASS
    - cleanup: both brokers, the fake, the listener and the example client stopped; the temp directories, the clone and its package store removed; nothing listens on 47991 (`ss -ltn`)
- [x] correct the Claude Code facts under "Context" and the guide from what the checks recorded
  - ➕ from the documentation only (no run): "Claude Code as an OAuth client" rewritten and marked ⚠️; the guide (`docs/integrations/remote-mcp.md`) now writes `claude mcp login peerbus --no-browser` with the `ssh -t` note, adds "Signing out" (`logout` revokes by the documentation, `remove` does not, so `logout` first), adds `claude mcp remove` and add again to the stale-client recovery, and recommends forwarding the root-form PRM path on a prefix mount, because the documentation names the well-known path and not the challenge
- [x] **chunk C gate**: `gofumpt -l .`, `go vet -tags e2e ./...`, `GOTOOLCHAIN=go1.26.0 golangci-lint run ./...`, `go test -race -count=1 ./...`, `make e2e`, `make cross`; coverage at or above the CI floor of 85% (record the total)
  - ➕ 2026-12-22: `gofumpt -l .` prints nothing, `go vet -tags e2e ./...` clean, golangci-lint 0 issues, `go test ./... -race -count=1 -timeout 300s -coverprofile=…` passes in every package with a total of **93.4%** (floor 85%), `make e2e` ok, `make cross` builds and vets linux, darwin and windows on amd64 and arm64
- [x] tick the box for moving this plan to `docs/plans/completed/` without moving it (not moved: the harness moves it)

### Task 15: [Final] Update documentation

Commit: `docs: final pass for the oauth facade`

**Files:**
- Modify: `README.md`, `CLAUDE.md`, `docs/wire-protocol.md`, `docs/integrations/*.md`, `skills/*/SKILL.md` where they drifted

- [x] re-read README, CLAUDE.md, the wire spec sections 1, 7, 8, 12, 13, 17 and 18, the guides and both skills against the final code (paths, parameters, lifetimes, limits, error codes, env vars, flags, the hand-check results); fix drift from review rounds; `go generate ./...` changes no rendered file
  - ➕ re-read against the code: env vars, flags (`login`, `mcp-config remote`, `token`), lifetimes and limits (against `TestOAuthLimitsAreTheDocumentedOnes`), the guides and the skills match; the one drift was CLAUDE.md listing `internal/oauth` and `internal/oauthtest` twice, now once; `go generate ./...` changes no rendered file
- [x] run `go generate ./... && go test -race -count=1 ./cmd/peerbus/... ./internal/claudeplugin/... ./internal/oauth/...`
- [x] move this plan to `docs/plans/completed/` (tick only; the harness moves it)

## Post-Completion

- **A real GitHub device flow on the authorize page**: a broker with a real OAuth app (`PEERBUS_GITHUB_CLIENT_ID`, device flow enabled, an allowed org) behind a TLS proxy; Claude Code `/mcp` Authenticate with a browser on the same machine: the choose page names the client, shows the redirect URI and the `read:org` line, "Sign in with GitHub" shows the code, github.com approval, the done page returns to Claude Code, the tools appear; then an account outside the allowed org gets the "not allowed" page and the client gets `access_denied` through the return page.
- **Browser on another machine**: the same with `claude mcp login peerbus --no-browser` over SSH, the URL opened on a laptop, the done page's URL pasted at Claude Code's prompt (fallback (a)); and with a client that has no prompt, the URL pasted into `peerbus login --paste` on the client's machine (fallback (c)).
- **Prefix mount**: a proxy that serves the broker under `/peerbus` with the host-root AS metadata route forwarded (required) and the root PRM form forwarded: a client that reads `resource_metadata` (Claude Code) signs in, and a client that ignores it and probes the RFC 9728 path form finds the metadata too.
- **Refresh in a long session**: a Claude Code session open for more than an hour, with several tool calls in parallel when the access token expires, keeps working (the refresh happens on the `401`; a race between two refreshes stays inside the grace and does not lose the grant), and `peerbus token list` shows one grant for it.
- **Other hosts**: the MCP Inspector's OAuth flow in proxy mode (direct mode is a browser client and unsupported), and Codex if it signs in to a remote MCP by OAuth.
- **Claude Code hand check** (moved here from Task 14, which did not run Claude Code). Needs an interactive terminal; run it on a development machine with a recent Claude Code, in a temp project directory, and record each answer under "Claude Code as an OAuth client" (removing the ⚠️ of each fact it confirms) and in the guide where it differs:
  1. `make build`; `export PEERBUS_CONFIG_DIR=$(mktemp -d) PBDB=$(mktemp -d)/peerbus.db`; `head -c 32 /dev/urandom | base64 | tr -d '=+/' > "$PEERBUS_CONFIG_DIR/alice.tok"`; start the broker in the background from the checkout: `PEERBUS_LISTEN=127.0.0.1:47991 PEERBUS_PUBLIC_URL=http://127.0.0.1:47991 PEERBUS_DB=$PBDB PEERBUS_STATIC_TOKENS=alice:$(cat "$PEERBUS_CONFIG_DIR/alice.tok") bin/peerbus serve > "$PEERBUS_CONFIG_DIR/broker.log" 2>&1 &` (`broker.log` below is that file).
  2. in the same shell: `mkdir -p /tmp/pbhc && cd /tmp/pbhc`; `claude mcp add --transport http pbhc http://127.0.0.1:47991/mcp --header "X-Peerbus-Session: hc" --scope local`.
  3. `claude mcp login pbhc --no-browser` (in `tmux` if driving it by script, since it needs a terminal). Record from `broker.log` whether it registered by DCR (`oauth client registered`) or fetched a metadata document, and from the printed URL the `redirect_uri` it requested (`localhost` or `127.0.0.1`, which port); `sqlite3 "$PBDB" "select redirect_uris from oauth_clients"` gives the registered one (with or without a port).
  4. Open the URL with any browser (or curl with a cookie jar), choose "Use a peerbus token", paste the token from `alice.tok`, copy the done page's address from the read-only field and paste it at Claude Code's prompt. Expect the login to succeed and `broker.log` to show `oauth grant created login=alice … method=token`.
  5. `claude -p --permission-mode default --allowedTools mcp__pbhc__bus_peers "Call bus_peers and report self"`: expect `alice/hc`.
  6. `claude mcp logout pbhc`: record whether `broker.log` shows `oauth grant revoked … reason=client` (the documentation says it revokes where the server supports it).
  7. `claude mcp login pbhc --no-browser` again and finish it as in 4: record whether it reused the client id (no new `oauth client registered`) with a new port, and that the port-agnostic match took it.
  8. Stop the broker, `sqlite3 "$PBDB" "delete from oauth_clients"`, start it again with the same command from the checkout, and run `claude mcp login pbhc --no-browser` in `/tmp/pbhc`: record whether Claude Code registered again by itself or stopped at the "unknown client" page, and whether the page's hint (logout, then remove and add again) was enough.
  9. Cleanup: `claude mcp logout pbhc`, `claude mcp remove pbhc --scope local`, stop the broker (`kill %1` in its shell), remove the temp directories and `/tmp/pbhc`; `ss -ltn | grep 47991` prints nothing.
- **Claude Code facts** marked ⚠️ under "The specifications" and "Claude Code as an OAuth client" that the hand check above does not confirm.
