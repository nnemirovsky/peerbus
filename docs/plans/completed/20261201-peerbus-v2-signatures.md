# peerbus v2, plan 2 of 6: SSH sender signatures

## Overview

Plan 1 gave every message a trust tier, but the only signature it knows is the shared HMAC secret: anyone holding the secret can sign as anyone. This plan adds per-sender signatures with SSH keys, in the OpenSSH `sshsig` format, so a message can be `signed` by its own sender and a compromised broker cannot forge it.

- **Senders sign with their own SSH key**, through ssh-agent (hardware keys, password managers) or a key file. `peerbus key init` creates a dedicated ed25519 key for peerbus.
- **Keys come from the sender's GitHub account** (SSH signing keys first, authentication keys only when the account has no signing key), or from **pins** a receiver sets locally, or, on a static-provider broker, from the broker's configuration (broker side only).
- **The broker verifies at ingest**, before it takes the hold of the caller, and records the fingerprint of the key that verified, so the audit chain commits to it. A signature that does not verify is refused.
- **Receivers verify themselves**, against keys fetched directly from GitHub or pinned, never against anything the broker says. Whether a receiver asks GitHub at all is recorded at `peerbus login`, never read from the broker later. `peerbus verify <message-id>` re-checks one stored message with fresh keys and prints the tier and, unless the record is `invalid`, the framed body.
- **"Require signed"**: a broker-wide switch (`PEERBUS_REQUIRE_SIGNED`) that refuses posts without a broker-verified SSH signature, and a per-receiver switch (`PEERBUS_ACCEPT=signed`) that drops `attested` messages before any surface sees them and holds back, without acking, a message whose keys could not be fetched.

This is plan 2 of the six stacked plans. It builds on branch `peerbus-v2-core` (PR #10) and goes in its own PR on top of it. Plans 3-6 (webhooks and remote MCP, plugin and skills, MCP OAuth, OIDC provider) come later.

## Context (from discovery)

- `internal/trust`: `Signer` (`Sign(payload) (wire.Sig, error)`), `Verifier` (`Alg()`, `Verify(payload, sig, from) error`), `Classify(msg, self, verifiers…)` with four rules; the HMAC signer and verifier. In `Classify` any verifier error is `invalid` (trust.go:188-204), and there is no context. A signature from an algorithm with no verifier gives `attested` with a note.
- `Classify` callers: `client.Receiver.Examine` (internal/client/receive.go:46, used by `Follower.consume` at internal/client/follower.go:142 and by `pull` at internal/cli/pull.go:116), `Receiver.Filter` (used by the generic drain at internal/adapter/generic.go:235) and `message get` (internal/cli/send.go:182). `Filter` raises the cumulative ack over dropped records too. Receivers are built in internal/adapter/cc.go:235, internal/adapter/generic.go:364 and internal/cli/cli.go:492.
- `internal/wire/message.go`: `Sig{alg, value}`, `AlgHMAC`, `Attestation{from, sig_check, key_fp, received_at}` with `sig_check` values `none`, `unverified`, `verified` (the last unused until now) and an always-empty `key_fp`. `internal/wire/api.go`: `InfoReply.Auth.Provider` already names the broker's provider.
- `internal/broker/http.go`: every authenticated operation runs through `handle` → `run` → `Service.hold` (`holders.RLock`, internal/broker/auth.go:80); `admit` takes `holders.Lock` (auth.go:190), so a pending hand-over blocks every new hold. `operation` drops the request context (http.go:124-128): `Send(caller, req)` has none.
- `internal/broker/send.go`: `checkSig` accepts `hmac-sha256` only (`unsupported_sig` otherwise, value non-empty hex at most 8192 bytes); the duplicate-id rule is `sentBefore`/`sameMessage` (payload bytes only) and `store.lookupDuplicate` (internal/store/message.go:143, payload bytes only); the `post` audit event already carries `sig_alg`, `sig_check` and `key_fp`; `store.messages` already has `sig_alg`, `sig_value`, `sig_check`, `key_fp` columns. No schema change is needed.
- `internal/client/sender.go`: `Retryable` retries only transport errors and 5xx; `Sender` takes one `trust.Signer` and needs no change.
- `internal/identity/github.go`: the GitHub client, `PEERBUS_GITHUB_API_URL`, the optional org token, no-redirect HTTP, a 15 s timeout, fail-open on errors; its `get` sends `Authorization: Bearer ` even with an empty token. `githubfake` is the fake GitHub every test uses.
- `internal/brokertest`: builds the service with `broker.NewService(b.opts.config, …)` and wires `githubfake` only into the identity provider.
- `internal/cli`: credentials (`url`, `token`, `login`, `hmac_secret`), `saveLogin` (internal/cli/auth.go:158, used by the device flow, `--finish` and `--token-stdin`), `sameBroker`/`brokerKey`, the config lock (`dirLock`, `UpdateCredentials`, `UpdateBindings` in lock.go; `writeJSON`, `renameOver` in config.go), `cli.Dial` builds signer and verifiers once and returns `Dialed`, `status`, `message get` (prints no framed text for an `invalid` record).
- New dependency: `golang.org/x/crypto` (`ssh`, `ssh/agent`), pure Go. `golang.org/x/sys` is already direct.
- OpenSSH `ssh-keygen -Y sign/verify` is available on linux and macOS runners and is used only in tests, for interoperability.

## Development Approach

- **testing approach**: Regular (code first, then tests in the same task)
- complete each task fully before moving to the next; small, focused changes
- **every task includes new or updated tests**, success and error paths, table-driven
- **Validation cadence (owner preference):** per task `go build ./...`, `go vet -tags e2e ./...` and `go test -race -count=1` on the touched packages; per chunk the full gate: `gofumpt -l .`, `go vet -tags e2e ./...`, `GOTOOLCHAIN=go1.26.0 golangci-lint run ./...`, `go test -race -count=1 ./...`, `make e2e`, `make cross`. Chunks: **A** = tasks 1-6 (sshsig, wire, keys, trust), **B** = tasks 7-9 (broker), **C** = tasks 10-16 (client, CLI), **D** = tasks 17-21 (adapters, suites, docs, acceptance).
- One commit per task with the subject on its `Commit:` line. No `Co-Authored-By`, no `Signed-off-by`, never override the git identity, never `git add -f`.
- Public repo rule: neutral names only (`alice`, `bob`, `example-org`, `broker.example`).
- Follow `CLAUDE.md`'s invariants. Signatures still cover the exact payload string; nothing re-encodes a payload.
- **CRITICAL: update this plan file when scope changes during implementation**

## Testing Strategy

- **Unit tests** in every new package; key material is generated in the test (`ed25519.GenerateKey`, `ecdsa`, `rsa` at 2048 bits for every positive case and 1024 bits only for the refusal test) or built from a seed made with `bytes.Repeat`/`strings.Repeat`, never a literal private key in the tree.
- **Interop tests** against OpenSSH: sign with `ssh-keygen -Y sign` and verify with peerbus, and the reverse. They skip with a reason when `ssh-keygen` is not on `PATH`, and on windows (Windows OpenSSH checks key-file ACLs and refuses temp-dir keys).
- **Portability**: file-mode (0600) assertions skip on windows; tests that serve an ssh-agent on a unix socket skip on windows and put the socket under `os.MkdirTemp("", "pb")` (macOS limits a socket path to 104 bytes, and `t.TempDir()` paths exceed it).
- **Integration** (`internal/integration`): the parity matrix gains an SSH-signing sender on every surface and a scenario table for the tiers.
- **e2e** (`e2e/`): real binaries with an in-test ssh-agent (`agent.ServeAgent` on a unix socket, always; no real-agent branch), the fake GitHub serving key lists, `peerbus verify`, and the require-signed switches. A real ssh-agent is part of the hand smoke in the last task.

## Progress Tracking

- mark completed items with `[x]` immediately when done
- add newly discovered tasks with ➕ prefix, blockers with ⚠️ prefix
- keep this plan in sync with the work

## Solution Overview

1. **One new algorithm, `sshsig`.** `sig.value` is the base64 (standard, padded, canonical) of the binary SSHSIG blob as defined by OpenSSH `PROTOCOL.sshsig`: magic `SSHSIG`, version 1, the signer's public key, namespace `peerbus`, empty reserved field, hash `sha512`, and the SSH signature over the signed-data structure. The public key travels inside the signature, so a verifier knows which key was used before it decides whether that key belongs to the sender. The namespace keeps a peerbus signature from ever passing as a git or file signature and the reverse.
2. **Verification has two independent halves.** The math (the blob verifies with its embedded key over the exact payload bytes) and the binding (the embedded key is one of the sender's keys). Math failure is `invalid`. Math success with a key that is not the sender's is not a forgery the receiver can prove, so it is `attested` with a note, never `signed`. This also keeps an old message `attested`, not `invalid`, after its sender removed the key from GitHub. A well-formed blob with a key type this side does not support is `attested` too, so a message is never lost across versions.
3. **Key sources, in order:** a receiver's pins for that login on that broker; when the receiver recorded a `github` provider for that broker, the sender's GitHub SSH signing keys, then their authentication keys only when GitHub answered that they have no signing key; on the broker side of a static broker, `PEERBUS_STATIC_KEYS`. The tier note names the source.
4. **Receivers never take keys or verdicts from the broker.** A client fetches GitHub keys from GitHub itself and caches them per GitHub API URL. Whether it asks GitHub is recorded only during `peerbus login`, from that broker's `info.auth.provider`, and is bound to the broker URL of the credentials the way the token is. The GitHub API URL is the client's own (`https://api.github.com` unless the client sets `PEERBUS_GITHUB_API_URL`), never the broker's. With no provider recorded for the resolved broker (credentials from plan 1, env-only clients, another broker), the client uses pins only.
5. **The broker verifies too**, for its own refusal and for the audit, before the hold: the send handler checks the math and resolves the key with the request context, then `Send` does the store work under the hold. A math failure is refused, a verified signature stores `sig_check: verified` and the fingerprint, a key the broker cannot bind stores `unknown_key`, a lookup that failed stores `unverified`.
6. **Require signed.** The broker switch refuses anything without a broker-verified SSH signature (`signature_required`, 403; `keys_unavailable`, 503 and retryable, when the lookup failed); a retry of a stored message still gets the original reply. The receiver switch `PEERBUS_ACCEPT=signed` drops a final `attested` record (log, ack, never surface) and treats a record whose keys could not be fetched as a consume failure (no ack, its own log held back while the other logs go on, re-read from the cursor), because "a duplicate is acceptable, a loss is not"; a lookup that failed for good is final `attested`. An HMAC `signed` record counts as signed on a receiver that holds the secret, since the receiver verified it itself; the broker's switch still refuses HMAC, because the broker cannot verify it.
7. **Signing on the sender**: an SSH signer from ssh-agent or a key file; when both an SSH key and an HMAC secret are configured, SSH wins. `cli.Dial` picks the one signer, so everything that sends (CLI, both adapters) signs through the unchanged `client.Sender`.

## Technical Details

### Signature

```json
{"alg": "sshsig", "value": "U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAg…"}
```

- `value` = base64 of the binary SSHSIG blob (not the armored `-----BEGIN SSH SIGNATURE-----` text). The broker's limit on `sig.value` is raised from "8192 hex bytes" to 8192 bytes of any accepted encoding. `wire.ValidSigValue(alg, value)`: hex for HMAC; for `sshsig`, standard padded base64 that is canonical, `base64.StdEncoding.EncodeToString(decoded) == value` (Go's decoder skips `\r` and `\n`, so without this one blob would have many `value` strings, and the duplicate-id rule compares `sig`).
- Namespace is exactly `peerbus`; hash algorithm `sha512` when signing, `sha256` or `sha512` accepted when verifying (OpenSSH allows both).
- Supported key types: `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, `ssh-rsa` with a signature `rsa-sha2-256` or `rsa-sha2-512` and a key of at least 2048 bits, `sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com` (FIDO keys; the user-presence flag is required, as OpenSSH requires by default: a signature with it clear is `invalid`. Corrected after the end-of-plan review, which found the earlier "not required" here and in the docs contradicting the code; `TestFIDOUserPresence` pins it).
- Two classes of refusal, told apart by sentinel errors of `internal/sshsig` (`errors.Is(err, sshsig.ErrInvalid)` / `sshsig.ErrUnsupported`):
  - **invalid**: a malformed or truncated blob, wrong magic or version, a namespace other than `peerbus`, a hash name other than `sha256`/`sha512`, bytes left inside the signature string after the signature (for a FIDO key, anything but its flags and counter; OpenSSH refuses them too, added after the end-of-plan review), a signature that does not verify. Broker: `invalid_signature` (400). Receiver: `invalid`; the receiver also refuses a `value` that is not canonical (`wire.ValidSigValue`, before decoding), as the broker does with `bad_request`.
  - The check order of `sshsig.Parse` decides the class of a blob with two defects, and docs/wire-protocol.md section 4.2 states it as one numbered list: value spelling, magic, version, fields and trailing bytes, namespace, reserved, hash name (invalid); key type name (unsupported); key parse (invalid); RSA size (unsupported); signature string and its trailing bytes (invalid); `ssh-rsa` SHA-1 (unsupported); the math (invalid).
  - **unsupported**: a well-formed blob with a certificate, a key type outside the list, an RSA key under 2048 bits, or an `ssh-rsa` (SHA-1) signature. Broker: `unsupported_sig` (400, the existing code). Receiver: `attested` with the note `ssh signature with an unsupported key, not checked here`.
- A fingerprint is OpenSSH's `SHA256:<base64 without padding>` of the public key blob.

### Tiers (changes to `trust`)

Rules 1 and 2 of plan 1 are unchanged (record consistency, direct-recipient check, `sig: null` → `attested`). Rule 3 for `sshsig`, math before binding:

| Blob and math | Binding of the embedded key | Tier | Note | Final |
| --- | --- | --- | --- | --- |
| malformed, wrong namespace, bad hash, math fails | – | `invalid` | the reason | yes |
| well-formed, unsupported key | – | `attested` | `ssh signature with an unsupported key, not checked here` | yes |
| holds | a pin of this broker | `signed` | `ssh key pinned for <login>` | yes |
| holds | a GitHub signing key | `signed` | `ssh signing key on GitHub` | yes |
| holds | a GitHub authentication key | `signed` | `ssh key on GitHub` | yes |
| holds | lookup succeeded, key not among them (the cached answer is under a minute old, or the refresh of the miss answered; see "Miss refresh") | `attested` | `ssh signature by a key not known for <login>` | yes |
| holds | no key source for the login (no pin, no recorded `github` provider) | `attested` | `ssh signature not checked here: no key source for <login>` | yes |
| holds | lookup failed for good (`keys.ErrLookupFinal`: a key list longer than one page of 100, a 4xx that is not a rate limit) | `attested` | `ssh signature not checked here, and asking again will not help: <reason>` | yes |
| holds | lookup failed otherwise (offline, a 5xx, a 403/429 rate limit, a timeout, the 5 s bound, a cache backoff) | `attested`, `Unchecked` | `ssh signature not checked here: <reason>` | no |

- `trust.Verifier` becomes `Alg() string` plus `Verify(ctx, payload []byte, sig wire.Sig, from string) (Binding, error)`. An error means `invalid`. `Binding{KeyFP, KeySource, Note string; Unbound, Unchecked bool}`: the zero value is `signed` (what `HMACVerifier` returns on success); `Unbound` is `attested` with `Note` (unknown key, no key source, unsupported key, a lookup that failed for good); `Unchecked` is `attested` that is not final.
- `trust.ClassifyContext(ctx, msg, self, verifiers…)`; `Classify` stays as the background-context wrapper. `trust.Result` gains `KeyFP`, `KeySource` and `Unchecked`.
- `trust.SSHVerifier{Keys keys.Resolver, Timeout time.Duration}`: parses the blob, checks the math, then calls `Keys(ctx, login, fp)` under `Timeout` (5 s on receivers, kept well under the stream idle watchdog); a timeout is `Unchecked`.
- Pins win: when a login has pins for the broker, only pinned keys bind and GitHub is not asked (`keys.Lookup`, below).
- **Final and transient lookup failures** (added after the chunk C review). The owner's rule is that a signed message is never lost, so no time or attempt bound ever drops a held record. Instead a failure is classified where it happens: one that asking again cannot change wraps `keys.ErrLookupFinal` and makes the record final `attested` with its note (dropped and acked under `PEERBUS_ACCEPT=signed`, shown with the note otherwise, exit 1 for `verify`); every other failure stays `Unchecked` and holds the record back. A sender cannot hold receivers back at will by giving its account more keys than a lookup reads.

### Key resolution (`internal/keys`)

- `keys.Resolver` interface: `Keys(ctx, login, want string) (Set, error)`. `want` is the fingerprint the caller needs to bind, `""` for "all keys" (`key fetch`); a plain source ignores it. `Set{Keys []ssh.PublicKey, Source map[string]Source}` (by fingerprint); `Source` is `pinned`, `github-signing`, `github-auth`, `static-config`. Errors: `keys.ErrNoSource` (final: no key source for this login), an error that wraps `keys.ErrLookupFinal` (the lookup failed for good, final) and any other error (lookup failed, not final). Logins are normalised with `wire.NormalizeLogin`.
- `keys.GitHub{APIURL, Token, HTTP}`:
  - `GET {api}/users/{login}/ssh_signing_keys?per_page=100`. A 200 with a non-empty list is the set (`github-signing`). A 200 with an empty list → `GET {api}/users/{login}/keys?per_page=100` (`github-auth`), the same client and token. A 404 on the signing list is the final empty set (the login does not exist on GitHub), with no request for the authentication keys; a 404 on the authentication list is an empty set too.
  - The fallback is decided by the entries GitHub listed, not by the keys that parsed: a signing list whose every entry is skipped as unparsable is an empty set, never a reason to take the authentication keys.
  - Any other answer or error, on any page of either list, makes the whole lookup fail: no partial set, and never a fallback to authentication keys. A body of `null` is malformed (not an empty list) and fails the lookup like any reply that is not a key list.
  - Final failures (`keys.ErrLookupFinal`, added after the chunk C review): a list longer than one page (a `Link: rel="next"` on its reply, more than 100 keys), and a 4xx other than 403-or-429 rate limits, 407, 408 and 425 (a 403 is a rate limit when it carries `X-RateLimit-Remaining: 0` or `Retry-After`, or its body says "rate limit", GitHub's secondary limit; a 429 always is). Everything else (transport errors, redirects, 5xx, rate limits, malformed replies, a page that is gone) can change and is not final.
  - A source that holds a token (the broker's `PEERBUS_GITHUB_ORG_TOKEN`) treats a 401, and a 403 that is no rate limit, as a refusal of the token (`keys.ErrTokenRefused`, not final; added after the end-of-plan review): the lists are public, so only the token can be what GitHub refuses, and the operator can fix it. Without a token both stay final. On the broker the post is then `unverified` (`keys_unavailable` under `PEERBUS_REQUIRE_SIGNED`), and both a final failure and a refused token are logged at Warn with the reason (at Debug when the cache answers from its backoff), so an expired token does not silently turn every post into `unknown_key`.
  - Each list is read in one request (`per_page=100`); a reply with `Link: rel="next"` fails the lookup for good and is not followed, so one lookup costs at most two requests, the signing list and the authentication list (changed after the external review: following up to 10 pages let one lookup cost 11 requests, past the broker's per-lookup budget and the cache's one-lookup-per-minute backoffs, so a sender with over 1,000 keys could use up a receiver's 60-request quota in six lookups; `TestGitHubReadsOnePageOfEachList`, `TestGitHubPageCap`). No redirects followed. Each response is bounded (1 MiB). No `Authorization` header without a token. An entry that does not parse as an authorized_keys key is skipped with a log line, never a failure.
- `keys.Cache` wraps a resolver, keyed by `(source id, login)` where the source id of a GitHub resolver is its API URL. Positive TTL 1 h on clients and 10 min on the broker, negative (empty set) TTL 10 min, stale entries served up to 24 h when the source fails. Concurrent lookups of one key coalesce (an in-flight map, no new dependency). The shared request runs on a context detached from every caller (`context.WithoutCancel` of the one that started it, so values carry over), bounded by the cache's own `FetchTimeout` (30 s by default): each caller waits on its own context and, when that ends, gets its own context's error, while the other callers keep waiting and the answer is still stored. One caller's cancellation (a broker client that disconnected, a receiver's 5 s bound) never fails another caller's lookup. `keys.CacheConfig` sets only `TTL`, `MissRefresh` and `Clock` (and the source and its id); the negative TTL, the stale limit, `FetchTimeout` and `FailBackoff` are the `Default*` constants (end-of-plan review: nothing set them). The client's cache runs on the clock `cli.Dial` is given (`cli.Env.Clock`), so its windows are testable.
  - **Miss refresh** (`MissRefresh`, 1 minute): when `want` is not in a current cached set (positive or negative), the age of the entry decides.
    - An entry fetched less than a minute ago is the source's answer for that moment: the miss is final, "not known", and costs no request.
    - An older entry makes the cache ask the source again (a miss of a login whose request is already in flight joins it), and that answer decides: the key binds, or it is final "not known".
    - A refresh that fails is a failed lookup (not final). A miss of the same key of the same login within a minute after that refresh was tried is a failed lookup too, without a request; a miss of another key asks for itself once the login's failure backoff (below) is over. The limit is per (login, fingerprint), and entries older than a minute are pruned.
    - A stale entry (past its TTL) never says "not known" (above): while the source fails, a stale entry that lacks `want` is a failed lookup.
    - Why: a failed lookup holds a record back on a `PEERBUS_ACCEPT=signed` receiver and stalls its log (no ack, re-read from the cursor). A sender who signs with fresh random keys would otherwise get each miss inside the minute after a refresh reported as a failed lookup and keep such receivers stalled with one message a minute. Under this rule, while the source answers, such keys cost at most one request per login per minute and are always final `attested` (dropped under `signed`, shown with the note otherwise); only an outage holds records back.
    - The window: a valid signature by a key the sender added on GitHub after this side last fetched the sender's keys, and used less than a minute after that fetch, is "not known" (final): `attested` on a receiver (dropped under `PEERBUS_ACCEPT=signed`; `peerbus verify <id>` re-checks it with fresh keys afterwards), `unknown_key` on the broker (`signature_required` under `PEERBUS_REQUIRE_SIGNED`; the sender may send again after the minute). A key added at any other time binds through the refresh, because the cached entry is then at least a minute old (positive TTL up to 1 h). Receivers and the broker use the same `keys.Cache` and therefore the same rule; neither adds a hold-back of its own on a miss.
  - **Final failures**: a request whose error wraps `ErrLookupFinal` starts the backoff like any failure (a stale entry that holds the wanted key still binds), but that backoff lasts the negative TTL (10 minutes), not `FailBackoff`: a final failure is an answer, kept like an answer of "no keys", so a client or the broker asks GitHub for that login at most once per negative-TTL window, and the backoff goes into `keys-cache.json` like the others, so a new process inside the window does not ask either; a failure that can change keeps the one-minute backoff (`failure.lasts`; changed after the second external review: the final backoff lasted a minute and no entry was stored, so a sender with more than 100 keys who posted once a minute made every receiver ask GitHub every minute, 60 to 120 requests an hour, the whole anonymous quota; `TestCacheFinalFailureStaysFinal`, `TestCacheSnapshotCarriesTheBackoff`, `TestDialKeepsTheFailureBackoffAcrossProcesses`). The price is that a sender who fixes the cause (trims the list to 100 keys) stays `attested` (`unknown_key` on the broker) for up to 10 minutes on a side that saw the failure; `Fresh()` (`peerbus verify`, `key fetch`) still asks. Every answer of that backoff, the refresh limit of a miss included, wraps the same error: final for the whole window, not "unavailable". The refresh limit of a key keeps the outcome of the login's latest request for the rest of its `MissRefresh`, which may outlast the backoff (a `MissRefresh` longer than the negative TTL): after the backoff a miss of that key is still final while the latest request failed for good, and not final once a later request (a `Fresh()` re-check, or one after the backoff) failed in a way that can change (changed after the external review: the limit answered a bare `ErrKeyUnconfirmed` after the backoff, so an `PEERBUS_ACCEPT=signed` receiver held the log about nine minutes on an answer already known final; `TestCacheFinalFailureStaysFinal`).
  - **Failure backoff** (`FailBackoff`, 1 minute, `keys.ErrSourceBackoff`; added after the chunk B review): a request for a login that fails (any error but `ErrNoSource`, a `FetchTimeout` included) starts a backoff for that login. Until it ends no lookup of the login asks the source: a missing entry is a failed lookup (`ErrSourceBackoff`), an expired entry is served only when it is under 24 h old and settles the question (as when the source fails) and is a failed lookup otherwise, and a miss of any key is a failed lookup (`ErrKeyUnconfirmed` and `ErrSourceBackoff`). A lookup that would join a request in flight still joins it; a successful answer (or `ErrNoSource`) ends the backoff. So a failing or rate-limited source costs at most one request per login per minute, whatever the lookups ask for (before, a missing or expired entry asked on every lookup and each new fingerprint asked after a failed refresh, so a caller signing with fresh random keys could keep GitHub's quota used up). The answer during the backoff is "unavailable", never "not known": a `PEERBUS_ACCEPT=signed` receiver keeps holding the record back and re-reads it (it binds once a request after the backoff succeeds), and the broker stores `unverified`, refused with `keys_unavailable` under `PEERBUS_REQUIRE_SIGNED`. The backoff goes into `Snapshot` (changed after the end-of-plan review: `EntrySnapshot.Failed` and `FailedFinal`, merged by `keys.MergeEntry`, where a later answer ends an earlier failure), and the client saves `keys-cache.json` after a failed request too, so a short-lived CLI process (`pull`, `verify` in a loop) started inside the backoff (a minute, 10 minutes for a final failure, see "Final failures") does not ask GitHub again either. A lookup whose own deadline (the receiver's 5 s bound) ends while the request runs on in the cache does not skip the save: the client waits for that request (`Cache.Settled`, up to the 5 s bound of the save) and saves what it stored, so a GitHub slower than 5 s still leaves its answer or backoff in the file; only a caller that gave up (cancelled: the process is ending) skips it (changed after the second external review: the save was skipped on any deadline, so while GitHub answered slower than 5 s every `pull` asked again and a slow failure never reached the saved backoff; `TestSavingResolverSavesAnAnswerThatOutlivesTheLookup`).
  - `WouldFetch(login, want) bool` (the `keys.Prober` interface, which `keys.Static` implements with `false`, and the type of the broker's resolver and of `broker.WithKeyResolver`) reports, without asking anyone, whether a lookup would start a request to the source now; the broker's lookup budget uses it.
  - `Fresh()` returns a view that always asks the source and never serves a stale entry: on failure it reports a failed lookup. It asks during a failure backoff too (an explicit re-check), a failure starts a backoff and an answer ends one. Its results are stored.
  - `Snapshot()`/`Load(snapshot)`: a pure data form of the entries for persistence; the cache does no file I/O.
- `keys.Pins`: a pure data type for `pins.json` = `{"<brokerKey(url)>": {"<login>": ["<type> <base64> [comment]", …]}}`, with parse (every line validated), marshal, add, remove by fingerprint, list. It does no file I/O.
- `keys.Static`: parsed from `PEERBUS_STATIC_KEYS` on the broker; a `Resolver`.
- `keys.Lookup{Pins func(ctx, login) ([]ssh.PublicKey, error), Next Resolver}`: a `Resolver` that returns the pins of the login when it has any (`pinned`), else asks `Next`, else (`Next` nil) returns `ErrNoSource`.
- File I/O lives in `internal/cli`, under the config lock: `cli.UpdatePins(ctx, dir, fn)` and `cli.UpdateKeyCache(ctx, dir, fn)` read, merge and write `pins.json` and `keys-cache.json` (both 0600). Pins are read from the file on every lookup (they are small), never cached; only GitHub results are cached. A corrupt `keys-cache.json` is ignored with a warning and rewritten; a corrupt `pins.json` is a `*ConfigError` at start, and a read that fails later counts as a failed lookup.

### Broker

- Config:
  - `PEERBUS_STATIC_KEYS` (static provider only; fatal on a GitHub broker): `login=<type> <base64> [comment];login=<type> <base64> [comment]`. Entries split on `;`, then on the first `=`; a comment may contain `=` but not `;`; no authorized_keys options; logins normalised; several keys per login allowed; each key validated at start; a login not in `PEERBUS_STATIC_TOKENS` is a fatal config error. A parse error names the entry by its position only (as `ParseStaticTokens` does) and never repeats any part of it, because the token list put into this variable by mistake would otherwise leave a token in the log.
  - `PEERBUS_REQUIRE_SIGNED`: `1`/`true`/`on` or `0`/`false`/`off`/unset, case-insensitive; any other value is a fatal config error.
  - GitHub key lookups use `PEERBUS_GITHUB_API_URL` and, when set, `PEERBUS_GITHUB_ORG_TOKEN`. `serve` warns at start when a GitHub broker has no token (60 requests per hour, and a lookup can cost two).
- The service holds one resolver: on a GitHub broker a `keys.Cache` (10 min TTL) over `keys.GitHub`, on a static broker `keys.Static`. `broker.WithKeyResolver(keys.Resolver)` overrides it; `cmd/peerbus/broker.go` builds it from the config and `brokertest` builds it against `githubfake` with its clock.
- `checkSig` accepts `hmac-sha256` and `sshsig` (through `wire.ValidSigValue`); any other algorithm stays `unsupported_sig`.
- Ingest, in two steps:
  1. **Prepare, outside the hold.** The send route gets its own handler built from `handle`'s steps: authenticate, read the body, then `Service.prepareSig(ctx, caller, req) (sigBinding, error)` with the request context, then `run` with `Send(caller, req, binding)`. For an `sshsig` signature `prepareSig` parses the blob and checks the math over the exact payload bytes (invalid → `invalid_signature`, unsupported → `unsupported_sig`, nothing stored), then resolves the keys of `caller.Login` (from `Authenticate`, never the payload's `from`) with `want` set to the fingerprint, under a 10 s bound. Before the resolver is called, a lookup that would ask the key source (`keys.Prober.WouldFetch`; the service holds its resolver as a `keys.Prober` since the end-of-plan review, so there is no type assertion and no silent fallback) takes a token from the **lookup budget** of `caller.Login`: a token bucket of 10 per hour per login (`keyLookupBudget`, `keyLookupWindow`, the bucket type of the send limiter, on the broker's clock; added after the chunk B review). A lookup past the budget is not made and the binding is `unverified` (`keys_unavailable` under `PEERBUS_REQUIRE_SIGNED`). A lookup answered from the cache, the static list or a backoff costs nothing, so a sender whose keys are cached never meets it. `prepareSig` runs before the session, payload and send-limit checks (and must stay outside the hold), so the budget, not the send limit, bounds the GitHub requests one authenticated caller can cause. Bound → `verified`; lookup succeeded, key not among them, or failed for good (`keys.ErrLookupFinal`, added after the chunk C review: no retry of the sender can change it, so it is no `keys_unavailable`) → `unknown_key`; lookup failed otherwise → `unverified`; `key_fp` is set in all three. HMAC → `unverified`; no signature or the `message` form → `none`. A hand-over between the two steps is caught by the hold's check.
  2. **Store, under the hold.** `Send` does what it does today (session, sender bound to `<login>/<session>`, recipient, rate limit, `post`) and stores the binding's `sig_check` and `key_fp`. With `PEERBUS_REQUIRE_SIGNED` and a binding other than `verified`, it first looks for a stored retry (`sentBefore`) and returns the original reply when there is one; otherwise it refuses: `unverified` → `keys_unavailable` (503, retryable), anything else (unsigned, `message` form, HMAC, `unknown_key`) → `signature_required` (403).
- The duplicate-id rule compares `sig` too, in `sameMessage` and in `store.lookupDuplicate`: a retry with the same payload and the same signature is the original; the same payload with another signature, or with a signature where the original had none, is `id_conflict`.
- `info` gains `signing: {algorithms: ["hmac-sha256","sshsig"], require_signed: bool}`. It names no key server: a client takes nothing from it but `require_signed`, for `status`.
- New `sig_check` value `unknown_key`; clients treat an unknown value as `unverified`. The broker's `attestation` never decides a tier.

### Client and CLI

- Client env (env, then credentials.json where a field exists):
  - `PEERBUS_SSH_KEY` / `ssh_key`: a path to a private key, a path to a public key, or a fingerprint. Unset → no SSH signing. A value that is neither an OpenSSH `SHA256:` fingerprint nor the path of an existing file (holds no control character, no `PRIVATE KEY`, names a file that is not a directory) is refused with the fixed `client.ErrSSHKeySelector`, which never repeats it: the key pasted in place of its path (`PEERBUS_SSH_KEY="$(cat id_ed25519)"`) must not reach a terminal, CI log or adapter log. `status`, `status --json` and `key show` print the setting through `client.ShownSSHKeySelector`, which shows it only when it is a fingerprint or an existing file (added after the chunk C review).
  - `PEERBUS_ACCEPT`: `any` (default) or `signed`; any other value is a usage error (exit 2).
  - `PEERBUS_GITHUB_API_URL`: the GitHub API URL used for a recorded `github` provider (default `https://api.github.com`). It changes the URL only and never turns GitHub lookups on. It wins over the address recorded at login (below).
  - **GitHub Enterprise receivers** (added after the end-of-plan review): a receiver of a GHE broker that looked keys up on github.com would check the GHE login `alice` against the keys of github.com's `alice`, another account. So `peerbus login` records `github_api_url` in `credentials.json` from the user's own `--github-api-url` flag or `PEERBUS_GITHUB_API_URL` (never from the broker), for a `github` provider only, bound to the broker URL like `provider` (a login again to the same broker without one keeps it; `logout` leaves it). `Resolve` takes `PEERBUS_GITHUB_API_URL`, then the recorded address for the resolved broker, then github.com. When the recorded provider is `github` and the address is github.com, `status` (a `warning:` line, `signing.key_warning`) and the adapter's start log (a Warn line) say that a GitHub Enterprise broker needs the receiver's `PEERBUS_GITHUB_API_URL`. Both print the same words through `cli.DescribeKeys`.
- Signing source (`client.LoadSSHSigner`): when `SSH_AUTH_SOCK` is set and the agent holds the selected key, sign through the agent. The key is matched by public key: from a `.pub` path, from the public half of a private key, from `(*ssh.PassphraseMissingError).PublicKey` (or the `.pub` sibling) for a passphrase-protected private key, or by fingerprint. The agent signer dials `SSH_AUTH_SOCK` again once after a failed sign (long-lived adapters outlive agent restarts). Else, when the value is an unencrypted private key file, sign with it. A passphrase-protected file the agent does not hold is refused with a hint (`ssh-add <file>`); a public key path or fingerprint the agent does not hold is an error at start. RSA keys sign with `rsa-sha2-512`. A key that can never sign (a certificate, a type outside the list, an RSA key under 2048 bits, an RSA signer that cannot choose `rsa-sha2-512`) is refused when the signer is made (`trust.NewSSHSigner` through `sshsig.CheckSigner`), so `cli.Dial` and both adapters stop at start with exit 2 and a message that names `PEERBUS_SSH_KEY` and the reason without repeating the setting, and `status` reports the key as unusable instead of naming it the signing key (changed after the external review: only nil was refused, so such a key started and failed every send). FIDO keys block each send until touched (documented). Windows: agent only through a unix socket in `SSH_AUTH_SOCK`; the named-pipe agent is not supported (documented).
- `credentials.json` gains `provider` and `ssh_key`. `provider` is written only by `peerbus login` (`saveLogin`, so the device flow, `--finish` and `--token-stdin` alike), from `info.auth.provider` of the broker it logs in to, together with `url`; `logout` leaves it (it belongs to the URL, not the token). `Resolve` returns it only when the resolved URL is `sameBroker` with `creds.URL`; otherwise, and when it is empty, the client uses pins only. `status` and the adapter's start log then say "run `peerbus login` to enable GitHub keys" (with no provider recorded; a recorded `static` provider says to pin the senders' keys instead).
- `cli.Dial` builds:
  - the signer: SSH when `ssh_key` is configured, else HMAC, else none (`client.Sender` is unchanged);
  - the verifiers: HMAC when a secret is configured, and `trust.SSHVerifier` over `keys.Lookup{Pins: read pins.json for the resolved broker, Next: a keys.Cache over keys.GitHub only when the recorded provider is github}`. The cache is loaded from `keys-cache.json` at start and saved through `cli.UpdateKeyCache` after each lookup that reached GitHub, answered or failed (not when only the caller's own context ended);
  - `Dialed.Accept` from `PEERBUS_ACCEPT`, carried to every receiver.
- `client.Receiver` gains `Accept` (`AcceptAny`, `AcceptSigned`), and `Examine(ctx, msg)`/`Filter(ctx, msgs)` take a context:
  - `AcceptAny`: as today; an `Unchecked` record is surfaced as `attested` with its note.
  - `AcceptSigned`: `signed` (SSH or HMAC) is surfaced; a final `attested` record is dropped like an invalid one (logged, acked, never surfaced); an `Unchecked` record is a consume failure, returned as `*client.UncheckedError` (with its `Log` and `Seq`), not acked, and it **holds back its own log and no other** (`client.Holdback`; changed after the chunk C review, before it stalled every log behind it, because pages and backlogs come log by log). It and every later record of that log are neither surfaced nor acked (nor examined) until it can be checked; every other log is consumed as usual. A signed message is never lost: no time or attempt bound ever drops a held record; only a failure that cannot change (`keys.ErrLookupFinal`, see "Tiers") makes it final `attested`, dropped and acked.
    - `Follower`: `consume` forgets the id; the follower holds the log for the rest of the attach (later records of it are skipped, neither handed to the handler nor acked), keeps consuming the other logs, backlog and live, and after a pause closes the stream and attaches again at once, so the held log is read again from its cursor, but never before the attach's `caught-up` (changed after the external review: the backlog comes log by log, ordered by log id, so a held log whose backlog took longer than the pause to arrive ended every attach before the logs behind it; now the pause and `caught-up` must both have come, whichever is second ends the stream; `TestFollowerReadsPastAHeldLogWhosePauseEndsFirst`); the pause is its `Backoff`, which grows while records stay unchecked and is not reset by the held attach's `caught-up`, and at least `Follower.HeldPause` (`client.DefaultHeldPause` = `keys.DefaultFailBackoff`, 1 minute; changed after the end-of-plan review), because a sooner re-read is answered by the key cache's backoff anyway and only makes the broker resend the held log, each record with a `deliver` audit row (the audit log is never pruned). `adapter.Config.HeldPause` passes a shorter one in tests.
    - `pull`: prints and acks the other logs to the end; the pages after the hold leave the held log out with an `after` floor above every seq (`Holdback.Floors`, in the acking and the `--no-ack` form), then exits 1 saying which message stays unread (one line per held log).
    - Generic drain: `Receiver.FilterHeld(ctx, msgs, &held)` skips the records of held logs, holds the log of an unchecked record and returns the consumed records; the drain reads the other logs to its bounds with the same floors, hands over what it consumed (`more` true while a log is held) and, when it consumed nothing at all, answers with an in-band error. `Holdback.Err` returns the held records' `*UncheckedError`, joined. (`Receiver.Filter`, a `FilterHeld` with its own `Holdback`, and `Holdback.Len` were removed after the end-of-plan review: only tests used them.)
  - `PEERBUS_ACCEPT` governs delivery (stream, `pull`, `bus_drain`). Lookups by id (`message get`, `verify`) print the record with its tier whatever the setting.
- Commands:
  - `peerbus key init [--file PATH] [--comment TEXT]`: generate an ed25519 key (default `<config dir>/id_ed25519_peerbus`, 0600, comment `peerbus`, refuses to overwrite), set it as `ssh_key` in credentials, print the public key and how to add it on GitHub as a signing key (`gh ssh-key add --type signing <file>.pub` or the settings URL).
  - `peerbus key show`: the configured signing key, its source (agent, file), fingerprint, and, when the recorded provider is `github`, whether it is published for the logged-in login and in which list (on a static broker: receivers need a pin).
  - `peerbus key fetch LOGIN [--fresh]`: the keys a receiver would use for LOGIN on the resolved broker, with their source.
  - `peerbus key pin LOGIN KEY|@FILE`, `peerbus key unpin LOGIN [FINGERPRINT]`, `peerbus key pins`: act on the pins of the resolved broker, through `cli.UpdatePins`.
  - `peerbus verify ID [--json]`: `message/get`, classify with keys fetched fresh (pins or GitHub as above, through `Fresh()`, never the broker's `attestation`). `signed` or `attested`: the tier line, key fingerprint and source, then the framed body. `invalid`: no framed body, the reason on stderr (like `message get`). `--json`: the classified record with `tier`, `tier_note`, `key_fp`, `key_source`, and the framed `text` only when not `invalid`. Exit 0 when `signed`, 1 when `attested` (final) or `invalid`, 2 on usage or configuration errors, 3 when the keys could not be fetched (could not check). It also verifies `hmac-sha256` when a secret is configured. A reply whose `id` is not the id asked for is refused, exit 1 and nothing printed, by `verify` and `message get` alike (`conn.getMessage`; added after the chunk C review): a broker could otherwise answer the lookup of an attested message with another, really signed, one. The broker's `sig_check` is shown only as one of the known values, anything else as `unknown`.
  - Every string from outside that a command prints in its human form goes through `framing.Field` (one line, no control character): the broker's answers and error messages in `status`, `verify`, `message get`, `key show`, a key server's answer. Error messages on stderr go through `framing.PlainText` and every line of them starts with `peerbus: ` (`app.printError`), so a broker's error message can neither act on a terminal nor print a line that looks like a command's output. `key show` and `status` look a login the broker named up on GitHub only when it is a valid login.
  - `status` reports the SSH key (source, fingerprint, published or not), require-signed on the broker (`info.signing`), `PEERBUS_ACCEPT` of this client, the recorded provider for the resolved broker (or "none recorded"), and where sender keys come from (`sender keys:`, `signing.sender_keys`, the GitHub API address in `signing.github_api_url`), with the GitHub Enterprise warning above.

### Framing

- Header tier: `tier signed (sshsig SHA256:<the first 12 characters after "SHA256:">)`, `tier attested (ssh signature by a key not known for alice)`.
- Channel meta: `sig=sshsig`, new keys `key_fp` and `key_source`. `pull --json` and `bus_drain` items gain top-level `key_fp` and `key_source`, beside `tier` and `tier_note`.
- All of them come from `trust.Result.KeyFP`/`KeySource`, the receiver's own result. `attestation.key_fp`, which `pull --json` already carries inside the record, is the broker's claim and decides nothing; the docs say so.

## What Goes Where

- **Implementation Steps**: code, tests, CI, docs in this repository.
- **Post-Completion**: a real GitHub account with a registered signing key, a hardware key through ssh-agent.

## Implementation Steps

### Task 1: The sshsig format

Commit: `feat(sshsig): sign and verify openssh sshsig blobs over bytes`

**Files:**
- Create: `internal/sshsig/sshsig.go`, `internal/sshsig/sshsig_test.go`, `internal/sshsig/interop_test.go`
- Modify: `go.mod`, `go.sum`

- [x] add `golang.org/x/crypto` (latest release older than two weeks) and record why in the package comment
- [x] `Sign(signer ssh.Signer, payload []byte) ([]byte, error)` producing the binary blob with namespace `peerbus` and `sha512`; RSA requires an `ssh.AlgorithmSigner` and signs with `rsa-sha2-512` (call sites wrap a `crypto.Signer` with `ssh.NewSignerFromSigner`)
- [x] `Parse(blob) (Sig, error)` and `(Sig) Verify(payload) error` checking magic, version, namespace, reserved, hash name, key type allow-list, RSA size, certificates and `ssh-rsa`/SHA-1 signatures; `Fingerprint(ssh.PublicKey) string`; sentinel errors for each refusal, each wrapping `ErrInvalid` or `ErrUnsupported` as in "Signature"
- [x] table-driven tests per key type (ed25519, ecdsa 256/384/521, rsa 2048 with both rsa-sha2 variants), tampered payload, tampered blob, wrong namespace, sha256 accepted, unknown hash, truncated input, certificate, rsa 1024, `ssh-rsa` signature; each refusal asserted in its class (`ErrInvalid` or `ErrUnsupported`)
- [x] interop tests: `ssh-keygen -Y sign -n peerbus` output verifies with `Verify`; a peerbus blob, armored, verifies with `ssh-keygen -Y verify -n peerbus` (skip with a reason without `ssh-keygen` and on windows)
- [x] run `go test -race -count=1 ./internal/sshsig/...` - must pass before task 2

### Task 2: Wire additions

Commit: `feat(wire): add sshsig, the new error codes and the signing info`

**Files:**
- Modify: `internal/wire/message.go`, `internal/wire/errors.go`, `internal/wire/api.go`, `internal/wire/message_test.go`, `internal/wire/errors_test.go`, `internal/wire/api_test.go`

- [x] `AlgSSHSig = "sshsig"`, `SigCheckUnknownKey`, error codes `invalid_signature` (400), `signature_required` (403) and `keys_unavailable` (503), `InfoSigning{Algorithms, RequireSigned}` in `InfoReply`, `ValidSigValue(alg, value)` (hex for HMAC, canonical standard base64 for sshsig, 8192 bytes max)
- [x] tests for the new codes and statuses (`keys_unavailable` is retryable by `client.Retryable`'s rule), the info JSON shape, `ValidSigValue` including a base64 value with an embedded newline refused
- [x] run `go test -race -count=1 ./internal/wire/...` - must pass before task 3

### Task 3: GitHub key source

Commit: `feat(keys): fetch ssh signing and authentication keys from github`

**Files:**
- Create: `internal/keys/keys.go`, `internal/keys/keys_test.go`, `internal/keys/github.go`, `internal/keys/github_test.go`
- Modify: `internal/identity/githubfake/githubfake.go`, `internal/identity/githubfake/githubfake_test.go`

- [x] `Set`, `Source`, `Resolver`, `ErrNoSource` as in "Key resolution"
- [x] `keys.GitHub`: signing keys, then authentication keys only on a 200 with an empty signing list (counted in listed entries, skipped ones included); 404 on the signing list is the final empty set with no second request; a `null` body fails the lookup; any error on any page fails the whole lookup; one page of each list, a `Link: rel="next"` is a final failure (changed after the external review, see Technical Details); no redirects; 1 MiB bound; no `Authorization` header without a token; unparsable entries skipped
- [x] `githubfake`: `GET /users/{login}/ssh_signing_keys` and `GET /users/{login}/keys` (JSON, paginated with `Link`), control API `AddSigningKey`, `AddAuthKey`, `RemoveKey`, the existing request log and `FailNext`/`FailNextAt` reused
- [x] tests: both lists, fallback only on an empty signing list, a failed signing-keys request does not fall back to authentication keys, a failure on page 2 gives no partial set, a `next` link to another host refused, the page cap, 404 (and no authentication-list request after it), a signing list of only unparsable entries does not fall back, a `null` body fails without falling back, redirect refused, oversized reply, no `Authorization` header without a token, a token sent when set
- [x] ➕ after the external review: one page of each list, a next page is a final failure, so a lookup costs at most two requests (`TestGitHubReadsOnePageOfEachList`, `TestGitHubPageCap`)
- [x] run `go test -race -count=1 ./internal/keys/... ./internal/identity/...` - must pass before task 4

### Task 4: The key cache

Commit: `feat(keys): cache key lookups per source with a refresh on a key miss`

**Files:**
- Create: `internal/keys/cache.go`, `internal/keys/cache_test.go`

- [x] `keys.Cache` keyed by `(source id, login)`: positive, negative and stale-on-error rules, an injected clock, coalesced concurrent lookups on a request detached from any one caller's context (bounded by `FetchTimeout`), safe for concurrent use
- [x] the miss refresh (as in "Miss refresh": an entry under a minute old answers a miss as final "not known"; an older one is refreshed and the answer decides; a failed refresh is a failed lookup, and the same key of the same login is not asked again for a minute); `Fresh()` never serves stale; `Snapshot`/`Load`
- [x] tests: hit, expiry, negative entry, stale on error, stale entry lacking `want` with the source down is a failed lookup, miss refresh finds a newly added key once the entry is a minute old and a key added inside the minute after the fetch is final "not known", a sender with a fresh random key every 20 s never gets a failed lookup and costs at most one request a minute, a failed refresh holds back only the same key for the minute while another key asks and the refresh after the minute decides, a miss joins a refresh in flight, `Fresh` failing with a stale entry present, two API URLs with the same login kept apart, concurrent lookups make one request, the caller that started a request giving up does not fail a lookup that joined it (and the answer is stored), snapshot round trip
- [x] ➕ after the external review: the refresh limit of a key keeps a final outcome of the login's latest request for its whole `MissRefresh` (`TestCacheFinalFailureStaysFinal`)
- [x] ➕ after the second external review: the backoff of a final failure lasts the negative TTL (10 minutes) and is saved in `keys-cache.json`, so a login GitHub refuses for good costs at most one lookup per window; a failure that can change keeps the one-minute backoff (`TestCacheFinalFailureStaysFinal`, `TestCacheSnapshotCarriesTheBackoff`, `TestDialKeepsTheFailureBackoffAcrossProcesses`)
- [x] run `go test -race -count=1 ./internal/keys/...` - must pass before task 5

### Task 5: Static keys, pins and the pins-first lookup

Commit: `feat(keys): parse static keys and pins and look up pins before github`

**Files:**
- Create: `internal/keys/static.go`, `internal/keys/static_test.go`, `internal/keys/pins.go`, `internal/keys/pins_test.go`, `internal/keys/lookup.go`, `internal/keys/lookup_test.go`

- [x] `keys.Static` (parse `PEERBUS_STATIC_KEYS` as in "Broker"; a `Resolver`)
- [x] `keys.Pins` data type (per broker key, per normalised login; parse, marshal, add, remove by fingerprint, list; lines validated)
- [x] `keys.Lookup` (pins win; `Next` nil gives `ErrNoSource`)
- [x] tests: static parse errors, a comment containing `=`, options refused, logins normalised; pins round trip, a pin of one broker not visible for another, an invalid line refused; pins winning over GitHub (GitHub not asked), no pins and no `Next` is `ErrNoSource`, a pins read error is a failed lookup
- [x] run `go test -race -count=1 ./internal/keys/...` - must pass before task 6

### Task 6: SSH signer and verifier in trust, and the new tier rules (chunk A gate)

Commit: `feat(trust): add the sshsig signer and verifier with key binding`

**Files:**
- Modify: `internal/trust/trust.go`, `internal/trust/trust_test.go`
- Create: `internal/trust/ssh.go`, `internal/trust/ssh_test.go`

- [x] `Verifier.Verify(ctx, payload, sig, from) (Binding, error)` and `Binding` as in "Tiers"; `HMACVerifier` updated; `ClassifyContext`, `Classify` as the background-context wrapper (existing callers compile unchanged); `Result` gains `KeyFP`, `KeySource`, `Unchecked`
- [x] `SSHSigner` (wraps an `ssh.Signer`, `Sign` returns `wire.Sig{alg: wire.AlgSSHSig, value: base64(blob)}`); `SSHVerifier{Keys, Timeout}` implementing the tier table
- [x] keep plan 1's behaviour for HMAC and for an algorithm without a verifier
- [x] tests for every row of the tier table (a fake `keys.Resolver`), the timeout giving `Unchecked`, a malformed base64 value, an HMAC message next to an SSH verifier
- [x] **chunk A gate**: `gofumpt -l .`, `go vet -tags e2e ./...`, `GOTOOLCHAIN=go1.26.0 golangci-lint run ./...`, `go test -race -count=1 ./...`, `make e2e`, `make cross` - must pass before task 7

### Task 7: Broker key resolution and configuration

Commit: `feat(broker): configure static keys, require-signed and the github key resolver`

**Files:**
- Modify: `internal/broker/config.go`, `internal/broker/config_test.go`, `internal/broker/service.go`, `internal/broker/server_test.go`, `cmd/peerbus/broker.go`, `cmd/peerbus/broker_test.go`, `internal/brokertest/brokertest.go`, `internal/brokertest/brokertest_test.go`

- [x] config: `PEERBUS_STATIC_KEYS` (static only, keys validated, unknown login fatal), `PEERBUS_REQUIRE_SIGNED` (its parser); the warning when a GitHub broker has no `PEERBUS_GITHUB_ORG_TOKEN`
- [x] the service's resolver per provider and `broker.WithKeyResolver`; `cmd/peerbus/broker.go` builds it from the config; `brokertest` builds a `keys.Cache` over `keys.GitHub` against `githubfake` with `b.clock`, and gains `WithStaticKeys` (or a documented `WithConfig` use)
- [x] `info` reports `signing`
- [x] tests for each config error, the no-token warning, the info shape on both providers, the resolver choice per provider, a brokertest broker never reaching the real GitHub
- [x] run `go test -race -count=1 ./internal/broker/... ./internal/brokertest/... ./cmd/...` - must pass before task 8

### Task 8: Verification at ingest

Commit: `feat(broker): verify ssh signatures at ingest and record the key fingerprint`

**Files:**
- Modify: `internal/broker/http.go`, `internal/broker/http_test.go`, `internal/broker/send.go`, `internal/broker/send_test.go`, `internal/broker/audit.go`, `internal/broker/handover_test.go`, `internal/store/message.go`, `internal/store/message_test.go`

- [x] the send handler of "Broker", step 1: `prepareSig(ctx, caller, req)` before `run`, with the request context and the 10 s bound; `Send(caller, req, binding)` under the hold; `checkSig` takes both algorithms
- [x] duplicate-id rule compares the signature in `sameMessage` and `store.lookupDuplicate`
- [x] the `post` audit event carries the real `sig_check` and `key_fp`
- [x] tests: verified (GitHub signing key, auth key, static key), unknown key, a key added on GitHub after a cached lookup verified through the miss refresh (with the cached entry at least a minute old), resolver failure, math failure refused with `invalid_signature`, wrong namespace refused, certificate and rsa 1024 refused with `unsupported_sig`, the binding taken from the caller's login and not the payload's `from`, retry with the same and with a different signature, audit rows (in `send_test.go`), a slow fake GitHub does not delay a concurrent `admit` or another caller's request
- [x] ➕ (chunk B review) the per-login lookup budget before the resolver (see "Broker", step 1) and the failure backoff of `keys.Cache` (see "Failure backoff"); tests in `internal/broker/keybudget_test.go` and `internal/keys/cache_test.go`
- [x] run `go test -race -count=1 ./internal/broker/... ./internal/store/...` - must pass before task 9

### Task 9: Broker require-signed (chunk B gate)

Commit: `feat(broker): refuse posts without a verified ssh signature when required`

**Files:**
- Modify: `internal/broker/send.go`, `internal/broker/send_test.go`

- [x] with `RequireSigned`, step 2 of "Broker": a stored retry returns the original first; `unverified` → `keys_unavailable` (503); unsigned, `message` form, HMAC and `unknown_key` → `signature_required` (403)
- [x] tests for each refused kind, a verified post passing, a retry of a stored message during a GitHub outage returning the original, a `client.Sender` retrying through `keys_unavailable` until GitHub recovers
- [x] **chunk B gate** (as in task 6) - must pass before task 10

### Task 10: Client signing sources

Commit: `feat(client): sign with an ssh key from ssh-agent or a key file`

**Files:**
- Create: `internal/client/sshkey.go`, `internal/client/sshkey_test.go`

- [x] `LoadSSHSigner(selector, getenv) (ssh.Signer, Source, error)` per "Client and CLI": agent by public key (including the public key of a passphrase-protected file) or fingerprint, re-dial after a failed sign, unencrypted private key file, refusal of a passphrase-protected file the agent does not hold with the hint
- [x] tests with an in-process agent (`agent.NewKeyring` served on a unix socket under `os.MkdirTemp("", "pb")`; skipped on windows), a key file, an encrypted key file held by the agent, an encrypted key file not held, a selector the agent does not hold, a sign after the agent restarted, an RSA key signing with `rsa-sha2-512`
- [x] ➕ after the external review: `trust.NewSSHSigner` refuses a key that can never sign (`sshsig.CheckSigner`), so `Dial` and the adapters exit 2 at start (`TestSSHSignerRefusesAKeyThatCannotSign`, `TestDialSigningKey`, `TestAdapterRefusesAKeyThatCannotSign`)
- [x] run `go test -race -count=1 ./internal/client/...` - must pass before task 11

### Task 11: Receiver context, acceptance and unchecked records

Commit: `feat(client): hold back unchecked records on a receiver that accepts signed only`

**Files:**
- Modify: `internal/client/receive.go`, `internal/client/receive_test.go`, `internal/client/follower.go`, `internal/client/follower_test.go`, `internal/cli/pull.go`, `internal/cli/send.go`, `internal/adapter/generic.go`, `internal/adapter/generic_test.go`

- [x] `Receiver.Accept`, `Examine(ctx, msg)`, `Filter(ctx, msgs)` and `*UncheckedError` as in "Client and CLI"; every caller passes its context (`Follower.consume`, `pull`, the generic drain; `message get` calls `ClassifyContext`)
- [x] `Follower.consume`: an `UncheckedError` forgets the id and is retryable (not `fatal`); `pull` acks what came before and exits 1; the generic drain hands over the records before it and leaves it and the rest unexamined and not pending
- [x] ➕ after the chunk C review: an unchecked record holds back its own log only (`client.Holdback`, `Receiver.FilterHeld`), on the follower, `pull` and the generic drain; tests that a second log keeps flowing while a first is held, on each
- [x] tests: `AcceptSigned` surfaces SSH and HMAC `signed`, drops and acks a final `attested`, holds back an `Unchecked` record on the follower (re-attaches, surfaces it once the fake resolver recovers, never acked before) and on the generic bus built in the test with an accepting receiver (comes again on the next drain); `pull` and `message get` keep passing unchanged (their stop under `PEERBUS_ACCEPT=signed` is tested in task 14, once `Accept` reaches the commands); `AcceptAny` surfaces an `Unchecked` record as `attested`; a cancelled context ends a blocked lookup
- [x] ➕ after the external review: the follower ends a held attach only after both the pause and `caught-up` (`TestFollowerReadsPastAHeldLogWhosePauseEndsFirst`)
- [x] run `go test -race -count=1 ./internal/client/... ./internal/cli/... ./internal/adapter/...` - must pass before task 12

### Task 12: Framing

Commit: `feat(framing): show the ssh key fingerprint and source in the header and meta`

**Files:**
- Modify: `internal/framing/framing.go`, `internal/framing/framing_test.go`, `internal/mcp/tools.go`, `internal/adapter/bus.go`, `internal/adapter/bus_test.go`, `internal/cli/pull.go`, `internal/cli/pull_test.go`

- [x] header and meta per "Framing", from `Result.KeyFP`/`KeySource` only; `key_fp`/`key_source` in `pull --json` records and in `mcp.InboundMessage` (filled by `adapter.inbound`); meta keys stay identifiers
- [x] tests for each tier line and the meta set, the fingerprint cut after the `SHA256:` prefix, a record whose `attestation.key_fp` differs from the receiver's result showing the receiver's
- [x] run `go test -race -count=1 ./internal/framing/... ./internal/mcp/... ./internal/adapter/... ./internal/cli/...` - must pass before task 13

### Task 13: Credentials record the provider at login

Commit: `feat(cli): record the broker's provider at login and read the signing settings`

**Files:**
- Modify: `internal/cli/config.go`, `internal/cli/config_test.go`, `internal/cli/auth.go`, `internal/cli/auth_test.go`

- [x] credentials gain `provider` and `ssh_key`; `saveLogin` reads `info.auth.provider` from the broker it logs in to and records it with `url`; `Resolve` returns the provider only when the resolved URL is `sameBroker` with `creds.URL`, and `SSHKey`, `Accept` (validated) and the client's GitHub API URL
- [x] tests: login records the provider (device flow, `--finish`, `--token-stdin`); old credentials without a provider resolve to none; `PEERBUS_URL` naming another broker does not inherit the recorded provider; an env-only configuration has none; `PEERBUS_GITHUB_API_URL` alone does not make a provider; an unknown `PEERBUS_ACCEPT` is a usage error; `logout` keeps the provider
- [x] ➕ after the second external review: `Resolve` refuses a GitHub API address (from `PEERBUS_GITHUB_API_URL` or the credentials file) that is no http or https URL with a host, as `login` does, with one shared check (`validGitHubAPIURL`), so commands and adapters exit 2 instead of starting with every key lookup failing (`TestResolveRefusesABadGitHubAPIURL`, `TestAdapterRefusesABadGitHubAPIURL`)
- [x] run `go test -race -count=1 ./internal/cli/...` - must pass before task 14

### Task 14: Pins and key cache files, and the verifier in `Dial`

Commit: `feat(cli): build the ssh signer and verifier from pins and the github key cache`

**Files:**
- Modify: `internal/cli/lock.go`, `internal/cli/lock_test.go`, `internal/cli/cli.go`, `internal/cli/cli_test.go`, `internal/cli/pull_test.go`

- [x] `cli.UpdatePins` and `cli.UpdateKeyCache` (read, merge, write under the config lock; a corrupt cache ignored with a warning; a corrupt `pins.json` a `*ConfigError`)
- [x] `cli.Dial` builds the signer (SSH over HMAC), the verifiers and `Dialed.Accept` per "Client and CLI"; the `conn` of the commands passes `Accept` to its receiver
- [x] ➕ (owner decision after the chunk A review) clients use `MissRefresh` = 10 minutes, not 1, so a sender that signs with fresh random keys costs a client at most one GitHub request per login per 10 minutes (two when the account has no signing key) and cannot exhaust an unauthenticated client's 60-requests-an-hour quota on its own; the broker keeps 1 minute (it may have a token). A GitHub `403`/`429` with a rate-limit header is reported as "keys unavailable" with the reset time in the note. The client cache keeps the default 1 minute failure backoff (see "Failure backoff"); `peerbus verify` and `key fetch` use `Fresh()`, which asks through it. Document the client window (a key added on GitHub is `attested` for up to 10 minutes on a client that fetched that sender's keys just before) in the README item of the documentation task.
- [x] tests: signed by a GitHub key, unknown key, keys unavailable, a recorded `static` and no provider never ask GitHub, a broker whose `info` names another provider after login changes nothing, the GitHub API URL comes from the client only (an `info` with extra members naming a key server is ignored), two processes saving the cache keep both entries, a corrupt cache does not stop `Dial`, an unusable SSH key is an exit-2 error, `pull` with `PEERBUS_ACCEPT=signed` stops before an unchecked record without acking it and exits 1
- [x] ➕ after the second external review: the key cache is saved after a lookup whose deadline ended before GitHub answered, once the request that outlived it is stored (`keys.Cache.Settled`; `TestSavingResolverSavesAnAnswerThatOutlivesTheLookup`, `TestCacheSettled`)
- [x] run `go test -race -count=1 ./internal/cli/...` - must pass before task 15

### Task 15: `peerbus key` commands

Commit: `feat(cli): add key init, show, fetch, pin and unpin`

**Files:**
- Create: `internal/cli/key.go`, `internal/cli/key_test.go`
- Modify: `internal/cli/cli.go`

- [x] the commands as specified; `init` refuses to overwrite and writes 0600; `show` reports whether the key is published and where; `fetch` accepts `--fresh`; pins of the resolved broker through `cli.UpdatePins`
- [x] tests for each command's output and errors against `brokertest` and `githubfake` (0600 assertions skip on windows), pins set for one broker not shown for another
- [x] run `go test -race -count=1 ./internal/cli/...` - must pass before task 16

### Task 16: `peerbus verify` and `status` (chunk C gate)

Commit: `feat(cli): verify a stored message by id with fresh keys`

**Files:**
- Create: `internal/cli/verify.go`, `internal/cli/verify_test.go`
- Modify: `internal/cli/cli.go`, `internal/cli/status.go`, `internal/cli/status_test.go`

- [x] `verify` per "Client and CLI": fresh keys, exit codes 0/1/2/3, no framed body for `invalid`, `--json`; the broker's `attestation` is shown for information only and never decides the tier
- [x] `status` lines for SSH key, broker require-signed, `PEERBUS_ACCEPT` and the recorded provider (with the `peerbus login` hint when there is none)
- [x] tests: signed by GitHub signing key, by pin, attested (unknown key), invalid (tampered record served by a proxy) printing no body on stdout in either form, a broker whose attestation says `verified` for a forged message still yields `invalid`, GitHub down gives exit 3 even with a cached entry, `--json` shape
- [x] **chunk C gate** (as in task 6) - must pass before task 17
- [x] ➕ after the chunk C review: a key lookup that fails for good (`keys.ErrLookupFinal`: a key list longer than one page, a 4xx that is not a rate limit) is final `attested` on receivers and `unknown_key` on the broker; transient failures stay unchecked
- [x] ➕ after the chunk C review: a key setting that is neither a fingerprint nor an existing file is refused without being repeated, and `status`/`key show` never print it
- [x] ➕ after the chunk C review: `verify` and `message get` refuse a reply with another id; `sig_check` is shown only as a known value; broker strings in `status`, `verify`, `message get`, `key show` and error lines on stderr are made safe for a terminal

### Task 17: Adapters sign and verify

Commit: `feat(adapter): sign and verify with ssh keys in both modes`

**Files:**
- Modify: `cmd/peerbus/adapter.go`, `cmd/peerbus/adapter_test.go`, `internal/adapter/mode.go`, `internal/adapter/connect.go`, `internal/adapter/cc.go`, `internal/adapter/generic.go` and their tests

- [x] `adapter.Config` carries `Accept` from `cli.Dialed`; the receivers of `cc.go` and `generic.go` use it; signer and verifiers already flow through `cli.Dial`
- [x] fail fast (exit 2) on an unusable key or an unknown `PEERBUS_ACCEPT`; the start log names the key source (pins only, or GitHub with its API URL)
- [x] tests: a cc and a generic adapter with an SSH key send `signed` messages, a receiving adapter shows the fingerprint, `PEERBUS_ACCEPT=signed` drops final `attested` and holds back unchecked records on both, holding back only the log of the unchecked record (the cc adapter through `client.Follower`, the generic one through `Receiver.FilterHeld`; a record of another log is surfaced meanwhile), and a lookup that failed for good (`keys.ErrLookupFinal`) is dropped, not held
- [x] run `go test -race -count=1 ./internal/adapter/... ./cmd/...` - must pass before task 18

### Task 18: Integration scenarios

Commit: `test(integration): cover ssh signatures across every surface`

**Files:**
- Modify: `internal/integration/drivers_test.go`, `internal/integration/harness_test.go`, `internal/integration/parity_test.go`, `internal/integration/scenarios_test.go`

- [x] every driver can send with an SSH key; the parity matrix runs once with SSH signing and asserts tier `signed` and the fingerprint on every receiver
- [x] scenarios: key removed from GitHub after the message (old message becomes `attested`, never `invalid`), pin overrides GitHub, broker that rewrites the attestation cannot raise a tier, broker and receiver require-signed, GitHub fails and then recovers on an `PEERBUS_ACCEPT=signed` receiver (the message is surfaced, not lost; the receiver's cache backs off for a minute after the failure, so move the clock past `FailBackoff` before expecting the record), a record held back on one log does not stop another log of the same receiver on any surface (follower, `pull`, generic drain), a GitHub that refuses a sender's keys for good (a list longer than one page, or a 4xx that is not a rate limit) makes that sender's messages final `attested` (dropped under `signed`, never held), a new key added on GitHub binds through the miss refresh (the receiver's cached entry at least a minute old; move the clock or let the entry age), static broker with `PEERBUS_STATIC_KEYS` and receiver pins, a receiver without a recorded provider stays pins-only
- [x] run `go test -race -count=1 ./internal/integration/...` three times - must pass before task 19

### Task 19: e2e

Commit: `test(e2e): sign through ssh-agent and verify by id with real binaries`

**Files:**
- Create: `e2e/ssh_test.go`
- Modify: `e2e/harness_test.go`

- [x] an in-test agent (`agent.ServeAgent` on a unix socket under `os.MkdirTemp("", "pb")`) passed to the binaries through `SSH_AUTH_SOCK`, `peerbus key init`, a key registered in the fake GitHub, CLI send → cc adapter push shows `signed (sshsig …)`, `peerbus verify` exit codes, broker `PEERBUS_REQUIRE_SIGNED` refusing an unsigned send, a tampered database record dropped
- [x] run `make e2e` three times - must pass before task 20

### Task 20: Documentation (chunk D gate)

Commit: `docs: document ssh signatures, key sources and require-signed`

**Files:**
- Modify: `docs/wire-protocol.md`, `README.md`, `CLAUDE.md`, `docs/integrations/cli.md`, `docs/integrations/generic-adapter.md`, `docs/upgrading-to-v2.md`, `docs/manual-e2e-claude-channel.md`, `SECURITY.md`, `internal/sshsig/sshsig_test.go`

- [x] wire spec: the `sshsig` value (canonical base64), verification rules and the two refusal classes, tiers table, new codes (`invalid_signature`, `signature_required`, `keys_unavailable`), `sig_check: unknown_key`, `info.signing`, the idempotency text (the signature is compared), and a test vector (payload, public key, blob) printed and pinned by `TestSpecificationPrintsTheVector` in `internal/sshsig/sshsig_test.go`, after the pattern of `TestSpecificationPrintsTheVectors` in internal/hmac/hmac_test.go (an ed25519 key from a `bytes.Repeat` seed, so the deterministic signature is pinned without a literal private key)
- [x] README security model per tier rewritten: `signed (sshsig)` = only the holder of that key could sign, bound to the login by GitHub or a pin; it proves authorship of the payload, not freshness (a broker can replay a signed message, on itself or on another broker of the same GitHub user); on a GitHub broker receivers bind by GitHub name, so a renamed or released name, or a user outside the broker's org policy, is not detected by receivers; what the broker can and cannot do; key removal and the revocation window (1 h positive TTL, up to 24 h stale while GitHub fails); the new-key window (a key used less than a minute after this side last fetched the sender's keys, and added after that fetch, is `attested`, see "Miss refresh"); `PEERBUS_REQUIRE_SIGNED` and `PEERBUS_ACCEPT=signed`; the provider recorded at login; FIDO touch per send; no Windows named-pipe agent
- [x] CLAUDE.md: architecture map (`internal/sshsig`, `internal/keys`) and import graph (`sshsig` ← `keys`; `sshsig`, `keys`, `wire` ← `trust`; `sshsig`, `keys` ← `broker`; `keys` ← `client`, `cli`); broker env (`PEERBUS_STATIC_KEYS`, `PEERBUS_REQUIRE_SIGNED`, the org token used for key lookups) and client env (`PEERBUS_SSH_KEY`, `PEERBUS_ACCEPT`, `PEERBUS_GITHUB_API_URL`); invariants: receivers never take keys or verdicts from the broker; the provider is recorded only at `peerbus login`, bound to the broker URL, never read from `info` afterwards, pins only without it; `pins.json` and `keys-cache.json` change only through `cli.UpdatePins` / `cli.UpdateKeyCache`; the ingest key lookup runs before the hold, never under it; math failure is `invalid`, an unknown or unsupported key is `attested`; under `PEERBUS_ACCEPT=signed` a final `attested` record is dropped and an unchecked one is a consume failure, never acked, that holds back its own log only (`client.Holdback`: the follower skips later records of that log and re-attaches after its backoff, `pull` and the generic drain read the other logs with a floor that leaves the held log out); a signed message is never lost: no bound drops a held record, only a lookup failure that cannot change (`keys.ErrLookupFinal`) makes it final `attested`; a key setting that is no fingerprint or file is never repeated
- [x] ➕ after the second external review: README, wire spec section 6 and `docs/integrations/cli.md` say that receivers ask GitHub without a token, so a GitHub Enterprise instance in private mode cannot serve receiver key lookups and its receivers have pins only (a receiver token stays out: owner decision to prefer the documentation fix)
- [x] **chunk D gate** (as in task 6) - must pass before task 21
- ➕ *End-of-plan review: the task commit did not change three of its listed files (`SECURITY.md`, `docs/upgrading-to-v2.md`, `docs/manual-e2e-claude-channel.md`), although the boxes above were ticked. They were updated by the review fixes: `SECURITY.md` scope in and out for the `sshsig` guarantees, the upgrade step for SSH keys and an old broker, the manual check of the `sshsig` tier and the `key_fp`/`key_source` meta keys (also in `CHANNELS_SCHEMA.md` and the spike note).*

### Task 21: Verify acceptance criteria

Commit: `docs(plans): complete the ssh signatures plan`

- [x] every item of Overview and every row of the tier table has code and a test that fails when it breaks (break each once); see "Acceptance record"
- [x] full gate; coverage stays at or above the CI floor (gofumpt, vet -tags e2e, golangci-lint 0 issues, `go test -race ./...`, `make e2e`, `make cross`; total coverage 94.0%, floor 85%)
- [x] smoke by hand: `key init`, sign through a real ssh-agent, `verify` against the fake GitHub, require-signed on the broker; see "Acceptance record"
- [x] tick the box for moving this plan to `docs/plans/completed/` without moving it (the harness moves it)

#### Acceptance record

Each claim was broken once in its code and the named test failed; the code was then restored. 63 runs: 60 failed their test at once (the 5 s bound, removed, makes `TestSSHVerifierTimeoutIsUnchecked` hang until the test timeout, which fails it too); one first try did not compile and was redone; two survived as equivalent mutants and were broken again at both layers: `key init` refuses an existing file by `os.Lstat` before the `O_EXCL` create (both removed: `TestKeyInit` fails), and a require-signed `unknown_key` falls through to the same `signature_required` default (made to pass: `TestSend_RequireSignedRefusals` fails).

Tier table (rule 3, `sshsig`), all in `internal/trust/ssh.go` and `TestClassifySSH` (internal/trust/ssh_test.go) unless named:

| Row | Code | Break | Failing test |
| --- | --- | --- | --- |
| malformed, wrong namespace, bad hash, math fails → `invalid` | ssh.go:93-106 | skip the math check; a parse error as unbound; bad base64 as unbound | `the_signature_does_not_verify`, `truncated_blob`, `another_namespace`, `malformed_base64_value` |
| unsupported key → `attested`, final | ssh.go:100 | return the parse error | `unsupported_key` |
| a pin → `signed` | ssh.go:136-137, bindNote ssh.go:144 | note of another source; empty `KeySource` | `pinned_key` |
| a GitHub signing key → `signed` | ssh.go:148 | auth note | `github_signing_key` |
| a GitHub authentication key → `signed` | ssh.go:150 | signing note | `github_authentication_key` |
| key not among them → `attested`, final | ssh.go:139; cache miss rule internal/keys/cache.go:298 | `Unbound` dropped (would be signed); `Unchecked`; a miss under a minute refreshes; a miss never refreshes | `lookup_succeeded,_key_not_among_them`, `..._with_an_empty_set`; `TestCacheMissRefresh`, `TestCacheRandomKeysNeverFailALookup` (internal/keys/cache_test.go) |
| no key source → `attested`, final | ssh.go:110, ssh.go:122 | `Unchecked` for a nil resolver; `ErrNoSource` not matched | `no_resolver_at_all`, `no_key_source` |
| lookup failed for good → `attested`, final | ssh.go:124; internal/keys/github.go:120, github.go:236 | `Unchecked`; no 4xx final; page cap not wrapping `ErrLookupFinal` | `lookup_failed_for_good_is_final`; `TestGitHubFailureIsFinalOnlyWhenAskingAgainCannotHelp`, `TestGitHubPageCap` |
| lookup failed otherwise → `attested`, `Unchecked` | ssh.go:118, ssh.go:134, internal/trust/trust.go:254 | `Unbound` in place of `Unchecked`; no 5 s bound; `Classify` dropping `Unchecked` | `lookup_failed`, `TestSSHVerifierTimeoutIsUnchecked` |

Overview:

| Claim | Code | Failing test when broken |
| --- | --- | --- |
| senders sign through ssh-agent | internal/client/sshkey.go:125 | `TestLoadSSHSignerAgentByEachSelector` (internal/client/sshkey_test.go) |
| or a key file | internal/client/sshkey.go:132 | `TestLoadSSHSignerKeyFile`, `TestLoadSSHSignerRSASignsSHA512` |
| an SSH key wins over an HMAC secret | internal/cli/cli.go:437 | `TestDialSigningKey` (internal/cli/dial_test.go) |
| `key init` makes an ed25519 key, 0600, refuses to overwrite, sets `ssh_key` | internal/cli/key.go:84, key.go:107-142 | `TestKeyInit`, `TestKeyInitFileAndComment`, `TestKeyInitKeepsOtherCredentials` (internal/cli/key_test.go) |
| GitHub signing keys first, authentication keys only on an empty signing list (by listed entries; not after a 404) | internal/keys/github.go:78-94 | `TestGitHubLists`, `TestGitHubFallbackOnlyOnEmptySigningList`, `TestGitHubFallbackDecidedByTheListedEntries`, `TestGitHubNotFoundIsEmpty` |
| pins win, GitHub not asked | internal/keys/lookup.go:32; internal/cli/cli.go:451 | `TestLookup` (internal/keys/lookup_test.go); `TestDialVerifiesBySenderKeys/a_pin_binds_without_asking_GitHub` |
| static keys on a static broker | internal/broker/service.go:142, internal/keys/static.go:68 | `TestSend_SSHStaticKey` (internal/broker/sig_test.go) |
| the broker verifies before the hold | internal/broker/http.go:261 | moved under `run`: `TestSend_SlowKeyLookupHoldsNothing` |
| and records the fingerprint, which the audit commits to | internal/broker/send.go:280, send.go:320 | `TestSend_SSHSignatureChecks` (stored row and `post` audit event) |
| a signature that does not verify is refused (and an unsupported one) | internal/broker/sig.go:82-84 | `TestSend_SSHRefusals` |
| bound to the caller's login, not the payload | internal/broker/sig.go:97 | `TestSend_SSHSignatureChecks` |
| receivers never take a verdict from the broker | internal/trust/trust.go:220 (a `sig_check: verified` shortcut added) | `TestClassify/the_broker_calling_it_verified_does_not_make_it_signed`, `TestVerifyInvalidPrintsNoBody` |
| the provider is recorded at login and bound to the broker URL, never read from `info` later | internal/cli/auth.go:162, internal/cli/config.go:253, internal/cli/cli.go:422 (an `info` read added) | `TestLoginRecordsTheProvider`, `TestResolveSigningSettings`, `TestDialVerifiesBySenderKeys` |
| `verify` checks with fresh keys, exit 3 when it cannot | internal/cli/verify.go:49, verify.go:124 | `TestVerifyGitHubDownIsExit3` |
| `verify` prints no framed body for `invalid` (text and `--json`) | internal/cli/verify.go:59-72 | `TestVerifyInvalidPrintsNoBody` |
| `PEERBUS_REQUIRE_SIGNED`: 403 for unsigned, HMAC, `message` form, unknown key; 503 when the lookup failed; a stored retry gets the original | internal/broker/send.go:104, send.go:146-165 | `TestSend_RequireSignedRefusals`, `TestSend_RequireSignedLookupFailed`, `TestSend_RequireSignedSenderRetriesThroughOutage`, `TestSend_RequireSignedRetryDuringOutage` |
| `PEERBUS_ACCEPT=signed` drops final `attested`, counts HMAC `signed`, holds back unchecked without ack | internal/client/receive.go:101-107, internal/cli/config.go:264 | `TestReceiverAccept`, `TestReceiverFilterHandsOverWhatCameBeforeAnUncheckedRecord`, `TestPullAcceptSignedStopsAtAnUncheckedRecord` |
| holding back its own log only | internal/client/receive.go:201, internal/client/follower.go:158 | `TestReceiverFilterHoldsBackOnlyTheLogOfAnUncheckedRecord`, `TestFollowerKeepsOtherLogsFlowingWhileOneIsHeld` |

Smoke by hand (real binary, real `ssh-agent -a`, separate config directories; every process stopped at the end):

- static broker with `PEERBUS_STATIC_KEYS`: `key init`, `ssh-add`, the private key moved away and `PEERBUS_SSH_KEY` set to the `.pub` so only the agent can sign (`key show`: `source: ssh-agent`); a signed send stored `sig_check verified`; the receiver without a pin saw `attested (no key source for alice)` and `verify` exit 1; after `key pin alice @…pub`, `verify` exit 0, `signed (ssh key pinned for alice)`; `PEERBUS_ACCEPT=signed pull` showed the signed message and dropped and acked the unsigned one; `verify` of an unknown id exit 1; after a restart with `PEERBUS_REQUIRE_SIGNED=1` an unsigned send was refused with `signature_required` and a signed one passed.
- GitHub broker against the fake GitHub: device-flow logins recorded `provider: github`; `key show` said the key is published as a signing key; the receiver saw `signed (ssh signing key on GitHub)` and `verify` exit 0; the key removed from GitHub made `verify` `attested (key not known)` exit 1, never `invalid`; GitHub stopped made `verify` exit 3.
- Found and fixed: `verify` printed an empty `()` after the fingerprint of a key that did not bind; it now prints the source only when there is one (`TestVerifyTiersAndExitCodes/a_key_GitHub_does_not_list_is_attested` asserts it and fails on the old output).

## Post-Completion

*Manual, outside CI*

- A real GitHub account: add the peerbus key as an SSH signing key, send, and `peerbus verify` from another machine; remove the key and see the old message turn `attested`.
- A FIDO key (`sk-ssh-ed25519`) through ssh-agent.
- Rate limits: an unauthenticated client asking GitHub for many logins; the cache keeps it under 60 requests per hour in normal use.
