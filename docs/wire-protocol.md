# peerbus wire protocol v2

This is the specification of the peerbus broker API. A client in any language
can be written from this document alone. The examples were produced by a real
broker and client; tokens are replaced by placeholders.

Protocol version: `v2`. There is no negotiation. A client and a broker that
do not both speak `v2` do not talk.

Contents:

1. [Transport](#1-transport)
2. [Names](#2-names)
3. [Payload](#3-payload)
4. [Signature](#4-signature)
5. [Message record](#5-message-record)
6. [Trust tiers](#6-trust-tiers)
7. [Errors](#7-errors)
8. [Operations](#8-operations)
9. [Send idempotency](#9-send-idempotency)
10. [Event stream](#10-event-stream)
11. [Delivery semantics](#11-delivery-semantics)
12. [Identity and tokens](#12-identity-and-tokens)
13. [Limits](#13-limits)
14. [Known limits](#14-known-limits)
15. [Minimal client checklist](#15-minimal-client-checklist)
16. [Webhooks](#16-webhooks)
17. [Remote MCP](#17-remote-mcp)
18. [OAuth for the remote MCP](#18-oauth-for-the-remote-mcp)

## 1. Transport

HTTP/1.1 with JSON bodies, plus one Server-Sent Events stream per attached
session. There is no WebSocket. The broker listens on `PEERBUS_LISTEN`
(default `127.0.0.1:47821`). It speaks plain HTTP. Encryption is the job of
the deployment (a TLS reverse proxy or a private network); see
[Known limits](#14-known-limits).

- Base path: `/v2`. Three groups of routes sit outside it and outside the rules
  below: `POST /mcp` (section 17); with OAuth on (`PEERBUS_PUBLIC_URL` set
  and the remote MCP on), the OAuth routes and the two `/.well-known/` metadata routes of section 18; and, on an `oidc` broker with its browser login on, the
  pages `GET /oidc/login` and `GET /oidc/callback` and the page
  `/oauth/authorize/oidc/go` of section 12. They
  have their own methods, content types, limits and error shapes. The two
  operations `auth/browser/start` and `auth/browser/finish` are under `/v2` and
  follow its rules.
- Every operation is `POST` with a JSON object as the body and
  `Content-Type: application/json`, and a JSON reply. The exceptions are
  `GET /v2/info` and `GET /v2/stream`.
- A body must be exactly one JSON object. A member the operation does not
  know is `bad_request`. So is anything after the object.
- Authentication is `Authorization: Bearer <token>` on every call except
  `GET /v2/info`, `POST /v2/auth/device/start`, `POST /v2/auth/device/poll`,
  `POST /v2/auth/browser/start` and `POST /v2/auth/browser/finish`.
- Every authenticated call checks the caller against the access policy
  again. A login that was denied after it logged in is refused on its next
  call.
- The token is checked when the header of a request arrives and **again when
  its body is complete**, and the second check holds for the whole operation:
  a token that was revoked, or whose login was given to another holder, while
  the client was still sending the body is `unauthorized`, and nothing of the
  operation happens.
- A reply is never cached (`Cache-Control: no-store`).
- A request body is limited to `6 * max_message_bytes + 65536 + 133000` bytes
  (the default is 1771400): a payload carried as a JSON string can grow six
  times when escaped, and 133000 bytes hold the acks of the largest page (500
  entries of the longest log kind, name and seq), which do not grow with the
  payload limit, so a page the broker returned can always be acked. The body
  of the four `auth/device` and `auth/browser` calls is limited to 4096 bytes. Over the limit is
  `too_large`.
- The check order is: path, method, content type, token, body size, body
  syntax, then the operation. A request to an unknown path is `not_found`
  whatever else is wrong with it.

## 2. Names

| Thing | Rule |
| --- | --- |
| login | `[A-Za-z0-9-][A-Za-z0-9._-]{0,38}`, compared and stored lowercase |
| session name | `[a-z0-9][a-z0-9._-]{0,62}` |
| peer name | `<login>/<session>` |
| topic | `[A-Za-z0-9][A-Za-z0-9._+/-]{0,199}`, case-sensitive |
| message id | `[A-Za-z0-9._-]{8,64}` |
| source | `[A-Za-z0-9._-]{0,64}` |

A login that arrives from outside (GitHub, the static token list, the allow
and deny lists) is lowercased once. A peer name on the wire is canonical: a
peer name whose login part has an uppercase letter is rejected with
`invalid_name` wherever it appears, in the payload `from` and `to` and in
request fields. The broker never rewrites a name inside a payload.

Up to version 0.4.0 a login held no `.` and no `_`. A client or a broker of
that age takes a peer name with one for invalid: it refuses to send to it, and
it drops a message from it as `invalid`. Upgrade the broker and every client
before the first such login joins.

The broadcast address is the string `*`. It is not a topic name.

These character sets contain no whitespace, quotes or angle brackets.

Every message goes to exactly one log. There are three kinds of log:

| Log ref | Holds |
| --- | --- |
| `{"kind":"topic","name":"<topic>"}` | the messages of a topic |
| `{"kind":"direct","name":"<recipient peer name>"}` | the direct messages of one session (its inbox) |
| `{"kind":"broadcast","name":"*"}` | the one built-in broadcast log |

`seq` starts at 1 and grows by 1 in each log. Order is total inside a log and
undefined across logs.

## 3. Payload

The payload is the content that a signature covers. It is a JSON object with
exactly these eight members, all present. The sender builds it.

```json
{"protocol_version":"v2","id":"7f3c9a1e52b84d06a1c2e3f405162738","from":"alice/laptop","to":"conflict/widgets/12+15","kind":"topic","ts":"2026-11-27T10:00:00Z","source":"peer-bus","body":{"text":"taking the parser change, rebasing after yours"}}
```

| Member | Type | Rule |
| --- | --- | --- |
| `protocol_version` | string | exactly `"v2"` |
| `id` | string | a message id; unique across the broker |
| `from` | string | the sender's peer name; must be the authenticated caller |
| `to` | string | a topic name (kind `topic`), a peer name (kind `direct`) or `"*"` (kind `broadcast`) |
| `kind` | string | `topic`, `direct` or `broadcast` |
| `ts` | string | RFC 3339 time |
| `source` | string | a label the sender chooses; may be empty. The broker-built form uses `peer-bus` when none is given. It says nothing a receiver can rely on: see the note below |
| `body` | any JSON value | the content |

The broker rejects a payload with `invalid_payload` unless noted:

- invalid UTF-8;
- not a JSON object, or data after the object;
- a repeated top-level member name (parsers disagree on which copy wins);
- an unknown or a missing member, or a member of the wrong type;
- `protocol_version` other than `v2`;
- `ts` that is not RFC 3339;
- `kind` and `to` that do not fit: a broadcast must go to `*`, a topic or
  direct message must not;
- a malformed or non-canonical name or id: `invalid_name`;
- `from` that is not the authenticated `<login>/<session>`: `sender_mismatch`;
- a payload longer than `max_message_bytes` from `GET /v2/info` (default
  262144): `too_large`. The limit counts payload bytes, not the request body.

**`source` is not an identity.** Any sender can put any value there; the
broker checks its character set and nothing else. What a receiver can rely on
is `from`, which the broker binds to the authenticated login, and the tier of
section 6. A rule keyed on `source` (escalation, filtering, trust) is a rule
any peer can step around or walk into.

The order of the members is a convention. The reference encoder writes them in
the order above with `body` copied in raw. Nothing re-encodes a payload: the
broker stores the exact string it received and returns it unchanged, and a
signature is checked against those bytes.

## 4. Signature

A payload may carry one signature. `sig` is an object with an algorithm and a
value, and it covers the exact payload string:

```json
{"alg":"hmac-sha256","value":"<hex of HMAC-SHA256(secret, payload bytes)>"}
{"alg":"sshsig","value":"<base64 of a binary SSHSIG blob>"}
```

- The signed bytes are the UTF-8 bytes of the payload string, exactly as the
  sender put it in the `payload` member of the send request. Nothing decodes
  and encodes a payload again before it is signed or checked.
- The broker accepts `hmac-sha256` and `sshsig`. Any other `alg` is
  `unsupported_sig`.
- The broker checks the shape of `value` for both: an empty value, one that
  does not fit the encoding of its algorithm and one longer than 8192 bytes are
  `bad_request`. So is a `sig` next to the `message` form of `send`, which
  the broker builds and nobody signed.
- What the broker does with the value differs. It never holds an HMAC secret,
  so it cannot check an HMAC: it stores it and records `sig_check:
  "unverified"`. It does check an `sshsig` signature, see below and
  [section 8](#post-v2send).

### 4.1 `hmac-sha256`

- The value is lowercase hex. A verifier decodes the hex, so the letter case
  of a received value does not matter.
- The secret must be at least 32 bytes.

Test vectors. Both use the secret
`0123456789abcdef0123456789abcdef0123456789` (42 bytes) and are pinned by
the tests of the reference implementation (`internal/hmac`):

| Payload | `value` |
| --- | --- |
| the topic payload of section 3 | `55cf5ffe90e33f9b32d2176a483d68e2ddbcfc40ef6a8f187771d9f2a1e83567` |
| the direct payload inside the record of section 5 (also the send example of section 8) | `be47149c39be44399dcdf0dd5c546397c8ed3610ce0e56485ca03f3130644bcb` |

To check an implementation, sign the payload text exactly as printed, with no
trailing newline:

```sh
printf '%s' "$PAYLOAD" | openssl dgst -sha256 -hmac "$SECRET" -hex
```

### 4.2 `sshsig`

The value is the standard base64 (RFC 4648, with padding, no line breaks) of
the binary signature blob of OpenSSH
[`PROTOCOL.sshsig`](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig),
not the armored text that starts with `-----BEGIN SSH SIGNATURE-----`. The
spelling is canonical: decoding the value and encoding the result again must
give the value. A value with a line break, a missing pad, pad bits that are not
zero or a stray character, and one longer than 8192 bytes, is `bad_request` on
the broker and `invalid` on a receiver, which checks the spelling before it
decodes anything. One blob therefore has one `value` string, which matters for
[section 9](#9-send-idempotency).

A `string` below is a 4-byte big-endian length followed by that many bytes.

```
byte[6]  "SSHSIG"
uint32   1                       version
string   publickey               the signer's public key, SSH wire format
string   namespace               "peerbus"
string   reserved                "" (empty)
string   hash_algorithm          "sha512" when signing; "sha256" or "sha512" accepted
string   signature               the SSH signature, SSH wire format
```

The blob has no bytes after the `signature` string, and the `signature`
string has none after the signature: for a FIDO key it ends with the flags
byte and the counter of `PROTOCOL.u2f`, for every other key with the signature
blob. OpenSSH refuses such bytes too ("unexpected bytes remain after
decoding"), and without the rule one blob would verify under many spellings.
The public key travels in the blob, so a verifier knows which key was used
before it decides whether that key belongs to the sender.

The signature is made over this structure (the "signed data"), which commits
to the hash of the payload bytes:

```
byte[6]  "SSHSIG"
string   namespace               "peerbus"
string   reserved                ""
string   hash_algorithm          the same name as in the blob
string   H(payload bytes)        SHA-256 or SHA-512 as named
```

The signature itself follows the key type: RFC 8709 for `ssh-ed25519`, RFC 5656
for `ecdsa-sha2-nistp256/384/521`, RFC 8332 for RSA (`rsa-sha2-256` or
`rsa-sha2-512`), and OpenSSH `PROTOCOL.u2f` for the two FIDO key types. The
namespace `peerbus` keeps a peerbus signature from passing as a git or file
signature, and the reverse.

Supported key types: `ssh-ed25519`, `ecdsa-sha2-nistp256`,
`ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, `ssh-rsa` keys of at least 2048
bits with a signature of format `rsa-sha2-256` or `rsa-sha2-512`,
`sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com`. For a
FIDO key the user-presence flag must be set, as OpenSSH requires by default: a
signature of a key made with `-O no-touch-required`, whose flag is clear, does
not verify (`invalid`). A signer uses `sha512` and, for RSA, `rsa-sha2-512`.

There are two classes of refusal:

- **invalid**: the blob is malformed or does not verify. Broker:
  `invalid_signature` (400). Receiver: tier `invalid`.
- **unsupported**: the blob is well formed, but it uses a key or a signature
  this side does not take. Broker: `unsupported_sig` (400). Receiver: tier
  `attested` with the note `ssh signature with an unsupported key, not checked
  here`. A message is never lost across versions because a newer sender used a
  key type this side does not know.

A verifier works through the blob in this order and ends at the first
refusal. The order decides the class of a blob with two defects (a
certificate with a wrong namespace is invalid; an unsupported key type with a
signature that does not parse is unsupported), so an implementation follows
it exactly:

1. The value is the canonical base64 of the blob (above). Invalid.
2. The magic is `SSHSIG`. Invalid.
3. The version is 1. Invalid.
4. The five strings are all there and nothing follows the last one. Invalid.
5. The namespace is `peerbus`. Invalid.
6. The reserved field is empty. Invalid.
7. The hash name is `sha256` or `sha512`. Invalid.
8. The key type name, the first string of the public key, is no certificate
   (a type ending in `-cert-v01@openssh.com`) and is on the list above.
   Unsupported. This is decided before the key itself is parsed.
9. The public key parses. Invalid.
10. An RSA key has at least 2048 bits. Unsupported.
11. The `signature` string parses, with nothing after the signature but the
    flags and counter of a FIDO key. Invalid.
12. The signature of an RSA key is not of the format `ssh-rsa` (SHA-1).
    Unsupported.
13. The signature verifies over the signed data (below) with the embedded key;
    for a FIDO key the user-presence flag is set. Invalid.

Verifying the math says that the holder of the embedded key signed these
payload bytes. It does not say that the key is the sender's. That is the
binding, decided separately in [section 6](#6-trust-tiers).

The fingerprint of a key is OpenSSH's: `SHA256:` followed by the unpadded
base64 of the SHA-256 of the public key blob (the `publickey` string without
its length).

#### Test vector

The key is the ed25519 key whose 32-byte seed is the byte `0x2a` repeated 32
times. Ed25519 signatures are deterministic, so the whole blob is fixed. The
vector is pinned by `TestSpecificationPrintsTheVector` in
`internal/sshsig/sshsig_test.go`; the tree holds no private key, the test
builds it from the seed.

Payload (the topic payload of section 3, no trailing newline):

```
{"protocol_version":"v2","id":"7f3c9a1e52b84d06a1c2e3f405162738","from":"alice/laptop","to":"conflict/widgets/12+15","kind":"topic","ts":"2026-11-27T10:00:00Z","source":"peer-bus","body":{"text":"taking the parser change, rebasing after yours"}}
```

Public key (authorized_keys form, without a comment):

```
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBl/ayPhbIUyxqvIOPrNXqeJvgx2spIDNAOb+os9No1h
```

Fingerprint: `SHA256:1Lt0B6m58n9i5yp9hABit7qhCJ/7aR7kRxt8QRziO8k`

Signed data, in hex. It is `SSHSIG`, `00000007` and `peerbus`, `00000000`,
`00000006` and `sha512`, `00000040` and the 64 bytes of the SHA-512 of the
payload:

```
53534853494700000007706565726275730000000000000006736861353132000000404d420cf73126dc2d369d20f0699470dc5b10928b20e79c926a92712b3b0490822be7a3a3fada2de77d8fc65aaa889d6d085d7475a7fa6b75d7646ec1a744fa7b
```

The `value` of the signature (the blob in base64):

```
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgGX9rI+FshTLGq8g4+s1ep4m+DHaykgM0A5v6iz02jWEAAAAHcGVlcmJ1cwAAAAAAAAAGc2hhNTEyAAAAUwAAAAtzc2gtZWQyNTUxOQAAAEAjPTcBeizwnHTG+xYcBpEjrA/oYfG8XDwX5u+9D6RgHnuyGQuIOa0TsIg4mLja4WD9cdd/B7chMZGNQ0nnkdQM
```

The blob is 177 bytes: the 10-byte header (magic and version), the 55-byte
public key string (4 for the length, 51 for the key), the `peerbus` string (11),
the empty reserved string (4), the `sha512` string (10) and the 87-byte
signature string (4 for the length, then 4 and 11 for the format name
`ssh-ed25519`, and 4 and 64 for the signature bytes).

OpenSSH accepts the same signature. With the payload in `payload.json` (no
trailing newline) and the `value` in `$VALUE`:

```sh
{ echo '-----BEGIN SSH SIGNATURE-----'; printf '%s' "$VALUE" | fold -w 70; echo; echo '-----END SSH SIGNATURE-----'; } > payload.sig
echo 'alice ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBl/ayPhbIUyxqvIOPrNXqeJvgx2spIDNAOb+os9No1h' > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I alice -n peerbus -s payload.sig < payload.json
```

prints `Good "peerbus" signature for alice with ED25519 key
SHA256:1Lt0B6m58n9i5yp9hABit7qhCJ/7aR7kRxt8QRziO8k`.

## 5. Message record

`pull`, the event stream and `message/get` return messages in this shape:

```json
{
  "id": "7f3c9a1e52b84d06a1c2e3f405162738",
  "log": {"kind": "direct", "name": "bob/ci"},
  "seq": 1,
  "payload": "{\"protocol_version\":\"v2\",\"id\":\"7f3c9a1e52b84d06a1c2e3f405162738\",\"from\":\"alice/laptop\",\"to\":\"bob/ci\",\"kind\":\"direct\",\"ts\":\"2026-11-27T10:00:00Z\",\"source\":\"peer-bus\",\"body\":{\"text\":\"hello bob\"}}",
  "sig": {"alg": "hmac-sha256", "value": "be47149c39be44399dcdf0dd5c546397c8ed3610ce0e56485ca03f3130644bcb"},
  "attestation": {"from": "alice/laptop", "sig_check": "unverified", "key_fp": "", "received_at": "2026-11-27T11:17:56.227406642Z"}
}
```

| Member | Meaning |
| --- | --- |
| `id` | the message id |
| `log` | the log the message was appended to |
| `seq` | its position in that log: 1 for the first message under a log name, then one more per message |
| `payload` | a JSON **string** holding the sender's exact payload text |
| `sig` | the signature object, or `null` for an unsigned message |
| `attestation` | written by the broker, covered by no signature |

**A pair of log name and `seq` names one message for good.** A log can be
removed and come back under its name: the inbox of a session that was deleted
(or ran out) and ensured again, a topic that retention deleted and somebody
posts to again. The new log goes on numbering after the last `seq` the
removed one had reached; it does not start at 1 again. So an ack or a pull
floor that a client still holds for the removed log can never point at a
message of the new one.

`attestation` is the broker's claim. A receiver never takes a tier, a key
or a verdict from it: `sig_check` and `key_fp` are for information, and the
receiver computes both again from the signature ([section 6](#6-trust-tiers)).

| Member | Meaning |
| --- | --- |
| `from` | the authenticated sender |
| `sig_check` | what the broker did with the signature: `none` (no signature), `unverified` (present, not checked by the broker: an HMAC, or an `sshsig` whose keys could not be looked up now), `verified` (an `sshsig` signature that verifies and whose key is one of the sender's keys) or `unknown_key` (an `sshsig` signature that verifies, with a key the broker could not tie to the sender). A client treats a value it does not know as `unverified` |
| `key_fp` | the fingerprint of the key of an `sshsig` signature (set with `verified`, `unknown_key` and `unverified`), else empty |
| `received_at` | when the broker stored the message |

## 6. Trust tiers

The receiver computes the tier of a message. The broker does not. A client
must run this check on every record before it shows the message to anyone.

Inputs: the record, and `self`, the receiving peer name (`<login>/<session>`)
for a record that came through `pull` or the stream, or empty for a lookup by
id with `message/get`.

1. The tier is **invalid** when any of these holds:
   - `payload` does not parse under the rules of section 3;
   - `payload.id` differs from `id`;
   - `payload.from` differs from `attestation.from`;
   - `payload.kind` and `payload.to` do not match `log` (a topic log named
     `payload.to`, a direct log named `payload.to`, the broadcast log for a
     broadcast);
   - `self` is set, the kind is `direct` and `payload.to` differs from `self`.
     This stops a broker from replaying a signed direct message into another
     session.
2. `sig` is `null`: **attested**.
3. The client has a verifier for `sig.alg`: the signature is checked as below
   and the result is **signed**, **attested** or **invalid**.
4. The client has no verifier for `sig.alg` (no secret here, or an algorithm
   it does not know): **attested**, with the note `signature present, not
   checked here`.

**`hmac-sha256`.** The client holds the secret. The signature verifies:
**signed**. It fails: **invalid**.

**`sshsig`.** Two independent halves, math first.

- The *math*: the blob verifies with its embedded key over the exact payload
  bytes ([section 4.2](#42-sshsig)). A failure of the invalid class is
  **invalid**. A blob of the unsupported class is **attested**; nothing more
  is checked.
- The *binding*: the embedded key is one of the keys of the sender's login
  (the login part of `payload.from`, in lowercase). The receiver finds those
  keys itself, from its own key sources, never from the broker.

| Blob and math | Binding of the embedded key | Tier | Note |
| --- | --- | --- | --- |
| malformed, wrong namespace, bad hash, math fails | not looked at | `invalid` | the reason |
| well formed, unsupported key | not looked at | `attested` | `ssh signature with an unsupported key, not checked here` |
| holds | a key the receiver pinned for this login on this broker | `signed` | `ssh key pinned for <login>` |
| holds | a GitHub SSH signing key of the login | `signed` | `ssh signing key on GitHub` |
| holds | a GitHub authentication key of the login, and the account has no signing key | `signed` | `ssh key on GitHub` |
| holds | the lookup answered and the key is not among the keys | `attested` | `ssh signature by a key not known for <login>` |
| holds | the receiver has no key source for the login | `attested` | `ssh signature not checked here: no key source for <login>` |
| holds | the lookup failed in a way that asking again cannot change | `attested` | `ssh signature not checked here, and asking again will not help: <reason>` |
| holds | the lookup failed in any other way (offline, a 5xx, a rate limit, a timeout) | `attested`, **unchecked** | `ssh signature not checked here: <reason>` |

Tier `signed` carries the fingerprint of the key and where it came from
(`pinned`, `github-signing` or `github-auth`). On a record whose math holds,
the other rows carry the fingerprint too.

*Unchecked* is an `attested` result that is not final: the receiver could not
get the answer, and a later look may bind the key. A client that shows
`attested` messages shows it with its note. A client that accepts `signed`
messages only must not drop it and must not acknowledge it: see
[section 11](#11-delivery-semantics). A result that is not unchecked is final.

**Key sources of the reference receiver**, in order:

1. The keys the receiver pinned for the login on this broker (a local file of
   `login`, public key lines). When the login has any pin, only pinned keys
   bind and GitHub is not asked.
2. When the receiver recorded `github` as the broker's provider at login
   (from `auth.provider` of `GET /v2/info`, read once, during login, and bound
   to that broker's address): the login's GitHub keys, fetched from the GitHub
   API by the receiver itself, never from an address the broker names. The API
   address is the receiver's own: `PEERBUS_GITHUB_API_URL`, else the address
   the user gave at `peerbus login` (`--github-api-url`, or
   `PEERBUS_GITHUB_API_URL` at that moment), recorded with the provider and
   bound to the same broker, else `https://api.github.com`. **A receiver of a
   GitHub Enterprise broker must set it to that instance's API**: otherwise it
   checks the Enterprise login `alice` against the keys of the github.com
   account `alice`, which may be somebody else's, and a broker that controls
   that account can forge `signed` messages. The reference client says so in
   `peerbus status` and in the adapter's start log when the address is
   github.com. The reference receiver sends no token, so an instance that
   refuses API requests without one (GitHub Enterprise in private mode)
   cannot serve its lookups: they fail for good (a `401` or `403`) or find no
   keys (a `404`), `sshsig` messages from that instance's users are final
   `attested`, and only pins bind on such a receiver.

   The GitHub rules, all of which a receiver must follow to bind what the
   reference one binds:

   - `GET {api}/users/{login}/ssh_signing_keys?per_page=100`. A `200` whose
     list has entries is the set (`github-signing`). A `200` with an empty
     list, and only that, leads to `GET {api}/users/{login}/keys?per_page=100`
     (`github-auth`). The fallback is decided by the entries GitHub *listed*,
     not by the ones that parsed: a signing list whose every entry is skipped
     binds nothing and never falls back to the authentication keys.
   - Each entry is an object whose `key` member is an authorized_keys line
     (`<type> <base64>`). An entry whose `key` does not parse is skipped, never
     a failure.
   - A reply that is not a JSON array of entries fails the lookup (not final),
     and so does a body of `null`, which is not an empty list.
   - A `404` on the signing list is final and empty (the login is not a
     GitHub account), with no request for the authentication keys; a `404` on
     the authentication list is an empty set.
   - Each list is read in one request of `per_page=100`. A reply with a
     `Link: rel="next"` (a list of more than 100 keys) fails the lookup for
     good and is not followed, so one lookup makes at most two requests, the
     signing list and the authentication list. No redirect is followed; at
     most 1 MiB is read of a reply. Any other answer, or an error, on either
     list fails the whole lookup: there is no partial set and no fallback to
     authentication keys after a failure.
   - A failure is final (and the note says why) when asking again will not
     change it: a list of more than 100 keys, or a 4xx that is not one of
     these. A `429`,
     and a `403` with `X-RateLimit-Remaining: 0` or a `Retry-After` header, or
     whose body says "rate limit" (GitHub's secondary limit), are rate limits.
     `407`, `408` and `425` are about this side's network and timing. A
     receiver that sends a token treats a `401`, and a `403` that is no rate
     limit, as a refusal of its token, which the token's owner can fix (the
     reference receiver sends none; the broker sends `PEERBUS_GITHUB_ORG_TOKEN`
     when it has one). None of these, and no transport error, redirect or 5xx,
     is final.
   - The embedded key binds when its fingerprint (section 4.2) is the
     fingerprint of one of the keys of the set.
   - The reference receiver bounds the lookup of one signature by 5 seconds; a
     lookup that runs out is a failure that is not final.
   - Lists are cached; when a wanted key is not in a cached list, the age of
     the list decides whether the miss is final or asks GitHub again (section
     14, "Key lists are cached").

No pin and no recorded provider means no key source: such a receiver shows
`sshsig` messages as `attested`, with the note for it. The broker's
`attestation.key_fp` never selects, adds or removes a key.

What the tiers mean:

| Tier | The receiver knows |
| --- | --- |
| `signed` (`hmac-sha256`) | the payload carries a valid signature made with a secret the receiver also holds. A broker without the secret cannot have forged or changed it. Anyone who holds the secret can have signed it as any sender |
| `signed` (`sshsig`) | the payload was signed by the holder of a key that the receiver's own key source lists for the sender's login. A broker cannot have forged or changed it. See below for what this does not prove |
| `attested` | the broker says the sender is `attestation.from`. A compromised or malicious broker can forge that. A signature may be present, but nothing tied it to the sender here |
| `invalid` | the record is inconsistent or the signature fails. Never show it |

What `signed (sshsig)` does **not** prove:

- **Freshness.** A signature covers the payload, which holds the message id and
  a `ts` the sender chose. A broker, or anyone who can read the log, can
  deliver the same signed message again later, to the same receiver or, when the
  same GitHub user is on another broker, to that broker. Receivers dedupe by
  id while an ack is outstanding, nothing more.
- **The account behind a login name.** On a GitHub broker the receiver binds by
  the login name in `from`. A name that was renamed or released, and a user
  who is outside the broker's org policy, are not detected by the receiver.
  The broker binds `from` to the numeric GitHub account; the receiver does not
  see that.
- **A key added a moment ago, or removed a moment ago.** Key lists are cached
  (see section 14), so a key just removed from GitHub still binds until the
  cached list expires, and a key just added is `attested` for a short window.
- **Anything about a message whose keys could not be fetched.** That message is
  `attested`, unchecked.

An `invalid` record is dropped. The reference client logs it to stderr,
acknowledges it like a consumed record so that it does not come back, and
moves on.

A receiver may accept `signed` messages only. Then a final `attested` record
is dropped and acknowledged like an `invalid` one, and an unchecked one is held
back ([section 11](#11-delivery-semantics)).

## 7. Errors

A failed call answers with an HTTP status and this body:

```json
{"error":{"code":"unknown_topic","message":"there is no topic \"nope\""}}
```

`retry_after_seconds` is present on `rate_limited` only; the same number is in
the `Retry-After` header. A `401` carries `WWW-Authenticate: Bearer`. A `401`
at `/mcp` of a broker with OAuth on (section 18) carries
`Bearer resource_metadata="<url>", scope="bus"` instead, with
`, error="invalid_token"` when a token was sent, and the body is this object
all the same. A facade token (section 18) is `unauthorized` on every `/v2` path.
The `message` is for people. Match on `code`.

| Code | Status | When |
| --- | --- | --- |
| `bad_request` | 400 | malformed input, an unknown member, a body that did not arrive in time, an `ack` beyond a log head |
| `invalid_name` | 400 | a malformed or non-canonical name, topic, id or source |
| `invalid_payload` | 400 | the payload breaks a rule of section 3 |
| `invalid_signature` | 400 | an `sshsig` signature that is malformed or does not verify over the payload (section 4.2) |
| `unsupported_sig` | 400 | a signature algorithm other than `hmac-sha256` and `sshsig`, or an `sshsig` blob that is well formed with a key type this broker does not take |
| `unsupported` | 400 | the device flow on a broker that has none (static, or an `oidc` issuer without a device endpoint); the browser login on a broker that has none; logout with a static token |
| `unauthorized` | 401 | a missing, unknown, expired or revoked token, or a token issued under another provider |
| `forbidden` | 403 | the access policy denies the identity |
| `sender_mismatch` | 403 | payload `from` is not the caller |
| `webhooks_disabled` | 403 | `webhook/set` or `webhook/test` on a broker that runs no webhooks (no `PEERBUS_WEBHOOK_ALLOW` or no key), or a `webhook/test` of a webhook the broker's key cannot open (the key changed) |
| `destination_not_allowed` | 403 | the webhook URL is refused by the broker's allowlist |
| `signature_required` | 403 | the broker requires a broker-verified ssh signature and the post has none, or its key is not the sender's |
| `not_allowed` | 403 | the login is not on the allowlist (device flow, browser login). On an `oidc` broker also a login refused for a missing refresh token, a login claim that is no peer login, or a name another account of the issuer holds: the text is the same fixed one, and the cause is in the broker log |
| `not_found` | 404 | unknown path |
| `unknown_session` | 404 | the caller has no session of that name |
| `unknown_recipient` | 404 | a direct message to a session that does not exist |
| `unknown_topic` | 404 | no topic of that name |
| `unknown_message` | 404 | no message of that id that the caller may read |
| `unknown_webhook` | 404 | the session has no webhook |
| `unknown_handle` | 404 | an unknown, expired or denied device-flow handle; for `auth/browser/finish` also a wrong one-time code, a wrong verifier, or a handle that was finished already |
| `method_not_allowed` | 405 | wrong HTTP method; the `Allow` header names the right one |
| `id_conflict` | 409 | the message id exists with other content |
| `session_exists` | 409 | `create_only` was set and the session exists |
| `webhook_active` | 409 | an event stream attaches to a session that pushes to a webhook (section 16) |
| `too_large` | 413 | a payload or a request body over its limit |
| `unsupported_media_type` | 415 | a `POST` without `Content-Type: application/json` |
| `rate_limited` | 429 | the send limit or the sign-in start limit (device and browser) |
| `internal` | 500 | the broker failed; details are in its log only |
| `keys_unavailable` | 503 | the broker requires a verified ssh signature and could not look up the sender's keys now; retry later |

## 8. Operations

`session` in a request is always the caller's own session **name** (without
the login). The owner comes from the token. A client that talks to a broker
for the first time calls `session/ensure` before anything else that names a
session.

| Path | Auth | Request | Reply |
| --- | --- | --- | --- |
| `GET /v2/info` | no | | broker facts |
| `POST /v2/auth/device/start` | no | `{}` | device code |
| `POST /v2/auth/device/poll` | no | `{handle}` | `pending` or a token |
| `POST /v2/auth/browser/start` | no | `{redirect_uri, state, code_challenge, code_challenge_method}` | `{handle, url, expires_in}` |
| `POST /v2/auth/browser/finish` | no | `{handle, code, code_verifier}` | `pending` or a token |
| `POST /v2/auth/whoami` | yes | `{}` | the caller |
| `POST /v2/auth/logout` | yes | `{}` | `{}` |
| `POST /v2/session/ensure` | yes | `{session, create_only?}` | the session |
| `POST /v2/session/list` | yes | `{active_within_seconds?}` | all sessions |
| `POST /v2/session/delete` | yes | `{session}` | `{}` |
| `POST /v2/topic/ensure` | yes | `{topic}` | the topic |
| `POST /v2/topic/list` | yes | `{prefix?}` | topics |
| `POST /v2/topic/info` | yes | `{topic}` | the topic |
| `POST /v2/subscribe` | yes | `{session, topic, from?}` | the subscription |
| `POST /v2/unsubscribe` | yes | `{session, topic}` | `{}` |
| `POST /v2/subscriptions` | yes | `{session}` | subscriptions |
| `POST /v2/send` | yes | `{session, payload, sig?}` or `{session, message}` | where it landed |
| `POST /v2/pull` | yes | `{session, limit?, after?}` | a page of unread records |
| `POST /v2/ack` | yes | `{session, acks}` | `{acked}` |
| `POST /v2/message/get` | yes | `{id}` | a message record |
| `POST /v2/webhook/set` | yes | `{session, url, secret, format?, header?, prefix?, encoding?}` | the webhook, section 16 |
| `POST /v2/webhook/show` | yes | `{session}` | the webhook |
| `POST /v2/webhook/clear` | yes | `{session}` | `{}` |
| `POST /v2/webhook/test` | yes | `{session}` | `{status, error?}` |
| `POST /mcp` | yes | JSON-RPC | the remote MCP, section 17 |
| `GET /v2/stream?session=NAME` | yes | | event stream, section 10 |

With OAuth on (`PEERBUS_PUBLIC_URL` set and the remote MCP on) the broker also
serves these routes, which are not `/v2` operations and answer in the OAuth
shapes of section 18 (`<p>` is the path of the public URL, empty for a root
mount, section 18.2):

| Path | Auth | Request | Reply |
| --- | --- | --- | --- |
| `GET /.well-known/oauth-protected-resource/mcp` | no | | protected resource metadata |
| `GET /.well-known/oauth-authorization-server<p>` | no | | authorization server metadata |
| `POST /oauth/register` | no | client metadata (JSON) | `201` client |
| `GET /oauth/authorize` | no | query | the sign-in page |
| `POST /oauth/authorize/github`, `/token`, `/cancel` | page cookie | form | `303` |
| `GET /oauth/authorize/wait`, `/return` | page cookie | query | page |
| `POST /oauth/token` | client id | form | tokens |
| `POST /oauth/revoke` | client id | form | `200` |

On an `oidc` broker with the browser login on (`PEERBUS_PUBLIC_URL` set, section
12) the broker also serves the pages `GET /oidc/login?b=<handle>` (a `302` to
the issuer) and `GET /oidc/callback` (the result page or an error page), and,
with OAuth on, `GET /oauth/authorize/oidc/go` (section 18.2).

### GET /v2/info

```
$ curl -s http://broker.example:47821/v2/info
{"protocol_version":"v2","broker_version":"0.0.0-dev","auth":{"provider":"static","device_flow":false,"browser_login":false},"limits":{"max_message_bytes":262144,"rate_limit":30,"rate_window_seconds":600},"signing":{"algorithms":["hmac-sha256","sshsig"],"require_signed":false},"retention_seconds":2592000,"session_ttl_seconds":2592000,"keepalive_seconds":20}
```

| Member | Meaning |
| --- | --- |
| `protocol_version` | `v2` |
| `broker_version` | the broker build |
| `auth.provider` | `static`, `github` or `oidc` |
| `auth.device_flow` | `true` when `auth/device/start` works (the `github` provider, and an `oidc` issuer that has a device authorization endpoint) |
| `auth.browser_login` | `true` when `auth/browser/start` works: an `oidc` broker with `PEERBUS_PUBLIC_URL` set whose issuer does not list `code_challenge_methods_supported` without `S256`. `false` on every other broker. A client that predates the member reads it as absent |
| `limits.max_message_bytes` | the payload size limit |
| `limits.rate_limit` | sends per session per log in one window; `0` means no limit |
| `limits.rate_window_seconds` | the window |
| `signing.algorithms` | the signature algorithms `send` accepts: `hmac-sha256` and `sshsig` |
| `signing.require_signed` | `true` when the broker refuses a post that has no broker-verified `sshsig` signature (`PEERBUS_REQUIRE_SIGNED`) |
| `retention_seconds` | message age limit and topic inactivity limit |
| `session_ttl_seconds` | session inactivity limit |
| `keepalive_seconds` | the stream ping interval |

On an `oidc` broker with a device endpoint and `PEERBUS_PUBLIC_URL` set (recorded
from a run against a local open-source issuer in a container, the broker on
`127.0.0.1`), the `auth` member is

```
{"provider":"oidc","device_flow":true,"browser_login":true}
```

and the other operations of that run answer:

```
$ curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{}' http://127.0.0.1:47991/v2/auth/whoami
{"login":"alice","provider":"oidc","via":"group:eng","token":{"created_at":"2026-12-22T09:15:00.000000000Z","expires_at":null}}
$ curl -s -X POST -H 'Content-Type: application/json' -d '{"redirect_uri":"http://127.0.0.1:51234/callback","state":"<state>","code_challenge":"<challenge>","code_challenge_method":"S256"}' http://127.0.0.1:47991/v2/auth/browser/start
{"handle":"<opaque>","url":"http://127.0.0.1:47991/oidc/login?b=<handle>","expires_in":600}
$ curl -s -X POST -H 'Content-Type: application/json' -d '{"handle":"<handle>","code":"pbbc_<code>","code_verifier":"<verifier>"}' http://127.0.0.1:47991/v2/auth/browser/finish
{"error":{"code":"unknown_handle","message":"unknown handle or code: it was never issued, has expired, was refused or was used already"}}
```

(the last with a handle that was never issued: HTTP 404). In the same run the
browser followed `GET /oidc/login?b=<handle>` (`302`, with the cookie
`peerbus_oidc_<id>` set for `Path=/oidc/`, `Max-Age=600`, `HttpOnly`,
`SameSite=Lax`) to the issuer's authorization endpoint with
`response_type=code`, `client_id`, `redirect_uri=<public URL>/oidc/callback`,
`scope=openid profile email offline_access`, `state`, `nonce`,
`code_challenge`, `code_challenge_method=S256` and `prompt=consent`, and came
back to `GET /oidc/callback?state=<state>&session_state=<issuer's>&iss=<issuer>&code=<code>`.
The result page then sent it to `http://127.0.0.1:<port>/callback?code=pbbc_<code>&state=<the client's state>`.

`info` names no key server, no key and no issuer. A client takes `require_signed` from
`signing` and nothing else, and only to tell its user. In particular the
client's choice to look up GitHub keys never comes from `info` after login
([section 6](#6-trust-tiers)).

### POST /v2/auth/device/start

Only on a broker with a device flow: `github`, or `oidc` with an issuer that
has a `device_authorization_endpoint` (`unsupported` otherwise). The broker
starts the provider's device flow (RFC 8628) and keeps the device code. The
client shows the code and polls. On an `oidc` broker the reply has the same
members, `verification_uri` is the issuer's, and `verification_uri_complete` is
never used.

Request `{}`. Reply:

```json
{"handle":"<opaque>","user_code":"WDJB-MJHT","verification_uri":"https://github.com/login/device","interval":5,"expires_in":900}
```

The user opens `verification_uri` and types `user_code`. The client calls
`auth/device/poll` every `interval` seconds, for at most `expires_in`
seconds. The shape of this reply is fixed by the code; the values above are
GitHub's usual ones and were not produced by a live GitHub.

The broker allows 30 starts per minute for the whole broker, then answers
`rate_limited`.

### POST /v2/auth/device/poll

Request `{"handle":"<handle>"}`. Reply while the user has not approved:
`{"status":"pending"}`. After approval:

```json
{"status":"ok","token":"pbt_<43 characters>","login":"alice"}
```

`expires_at` (an RFC 3339 time) is present only for a token that expires; a
token that never does has no such member here. (`auth/whoami` writes `null`
in that case.) Errors:
`not_allowed` (the account is not allowed on this broker) and
`unknown_handle` (also after expiry or denial). Poll at least `interval`
seconds apart.

### POST /v2/auth/browser/start

Only on a broker whose `info` says `auth.browser_login` (`unsupported`
otherwise). It needs no token. The client listens on a loopback address,
starts the login with it and a PKCE challenge it made, and shows the user the
address to open in a browser. The login is the authorization code flow of the
`oidc` provider (section 12), and the token reaches the client only by the
loopback redirect plus the finish call below.

```json
{"redirect_uri":"http://127.0.0.1:51234/callback","state":"<24 random bytes, base64url>","code_challenge":"<S256 of the verifier, 43 characters>","code_challenge_method":"S256"}
```

- `redirect_uri`: an `http` URL whose host is `127.0.0.1`, `[::1]` or
  `localhost`, with an explicit valid port, no query, fragment or user info,
  printable ASCII, at most 256 bytes.
- `state`: 16 to 256 characters of `[A-Za-z0-9-._~]`. The broker returns it
  unchanged on the loopback redirect.
- `code_challenge`: 43 to 128 characters of `[A-Za-z0-9-._~]`, the S256
  challenge of a verifier the client keeps. `code_challenge_method` is `S256`
  and nothing else.

Reply:

```json
{"handle":"<opaque>","url":"https://broker.example/oidc/login?b=<handle>","expires_in":600}
```

The user opens `url`. The broker sends the browser to the issuer, takes the
callback, applies the access policy and then sends the browser to the
`redirect_uri` with a one-time code (below). The client calls
`auth/browser/finish` with it. Errors: `unsupported`, `bad_request` (a
`redirect_uri`, `state` or challenge that breaks a rule above) and
`rate_limited` (past the 30 starts a minute that this shares with
`auth/device/start`, or with 1000 logins waiting).

What the browser is sent to, at the end of the sign-in. The broker sends it
automatically only to the `redirect_uri` the client named, by the meta refresh
of its result page, and with a link (and the address in a read-only field, for
a browser on another machine, which hands it to `peerbus login --paste` on the
client's machine):

```
http://127.0.0.1:51234/callback?code=pbbc_<43 characters>&state=<the client's state>
http://127.0.0.1:51234/callback?error=access_denied&state=<the client's state>
http://127.0.0.1:51234/callback?error=temporarily_unavailable&state=<the client's state>
```

The first is a signed-in user. `access_denied` is a refusal by the access
policy, or a sign-in cancelled at the issuer, and `temporarily_unavailable`
any other failure (the issuer's `error_description` is never shown or
forwarded). The code is `pbbc_` and 32 random bytes in base64url, valid once.

### POST /v2/auth/browser/finish

It needs no token. Request, from the loopback redirect and the verifier of the
challenge:

```json
{"handle":"<handle>","code":"pbbc_<43 characters>","code_verifier":"<the verifier>"}
```

The reply has the shape of `auth/device/poll`: `{"status":"pending"}` while the
user has not finished at the issuer, and after the sign-in

```json
{"status":"ok","token":"pbt_<43 characters>","login":"alice","expires_at":"2026-12-22T12:00:00Z"}
```

(`expires_at` only when the token expires). The broker records the login, its
stored refresh token and the token in one transaction only at this call, so a
sign-in that is never finished leaves nothing behind. Errors: `not_allowed`
(the issuer's account is refused, or the name is held by another account of the
issuer) and `unknown_handle`. A wrong code is `unknown_handle` and changes
nothing: the code cannot be guessed. A right code with a verifier that does not
match the challenge is `unknown_handle` too, and the broker drops the
login: whoever has the code is not the client that started it. A handle is
good for 10 minutes to sign in and 5 more to finish (at most 15 after the
start), and is spent by a finish.

### POST /v2/auth/whoami

```
$ curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{}' http://broker.example:47821/v2/auth/whoami
{"login":"alice","provider":"static","via":"static","token":{"created_at":"2026-11-27T11:17:44.438081433Z","expires_at":null}}
```

`via` is `static`, `user`, `org:<name>`, `group:<name>` or `domain:<name>`: how
the login was admitted (the last two on an `oidc` broker).
`token.expires_at` is `null` when the token never expires.

### POST /v2/auth/logout

Revokes the presented token. Reply `{}`. A token of the static configuration
is refused with `unsupported`: it ends only when it is removed from
`PEERBUS_STATIC_TOKENS`.

### POST /v2/session/ensure

Creates the session if it is absent, with its inbox and a broadcast cursor at
the current head, and records that it was seen.

```
{"session":"laptop"}
{"session":{"name":"laptop","created_at":"2026-11-27T11:17:45.423003428Z","last_seen_at":"2026-11-27T11:17:45.423003428Z","attached":false},"created":true}
```

With `"create_only":true` an existing session is `session_exists`.
`attached` says whether the session has a push sink now (an event stream or an
active webhook), and `sink` which one, as in `session/list`.

A `create_only` call whose answer did not arrive (a network error, a 5xx) may
have been carried out. A client that repeats it under the same name and gets
`session_exists` can tell its own session from somebody else's without
comparing clocks: a plain `session/ensure` touches the session, so
`last_seen_at - created_at` of its answer is the age of the session by the
broker's clock. A session that is no older than the client's first unanswered
call, and that is not `attached`, is the one that call created. The reference
`cc` adapter does this for the name it makes up, so a lost answer leaves no
session behind; any other `session_exists` makes it pick another name.

### POST /v2/session/list

Lists the sessions of every identity. `active_within_seconds` keeps those
seen within that many seconds. `attached` is true while the session has a push
sink: an event stream or an active webhook. `sink` says which, `"stream"` or
`"webhook"`, and is absent when there is none.

```
{"active_within_seconds":3600}
{"sessions":[{"name":"alice/laptop","attached":false,"last_seen_at":"2026-11-27T11:17:45.466863782Z"},{"name":"bob/ci","attached":false,"last_seen_at":"2026-11-27T11:17:45.541899074Z"}]}
```

### POST /v2/session/delete

Deletes the caller's session, its cursors and its inbox, and closes its
stream. Reply `{}`.

### POST /v2/topic/ensure, topic/info, topic/list

```
{"topic":"conflict/widgets/12+15"}
{"topic":{"name":"conflict/widgets/12+15","created_at":"2026-11-27T11:17:45.438863474Z","created_by":"alice","head":0,"last_activity_at":"2026-11-27T11:17:45.438863474Z"},"created":true}
```

`created_by` is the login for a topic made by `topic/ensure`, and the peer
name for a topic made by `subscribe` or `send`. `head` is the `seq` of the newest message, `0` for a topic nobody has posted
to. `topic/info` returns `{"topic":{...}}` or `unknown_topic`. `topic/list`
takes `{"prefix":"conflict/"}` and returns `{"topics":[...]}`. There is no
access control on topics: any accepted identity may create, read and post to
any topic.

### POST /v2/subscribe

Creates the topic if it is absent.

```
{"session":"laptop","topic":"conflict/widgets/12+15","from":"start"}
{"subscription":{"log":{"kind":"topic","name":"conflict/widgets/12+15"},"cursor":0,"head":0,"unread":0}}
```

`from` chooses the cursor:

| `from` | Cursor |
| --- | --- |
| omitted | a new subscription starts at `start`; an existing one is left alone |
| `start` | before the first retained message: replay everything retained |
| `end` | at the head: only new messages |
| `seq:<n>` | after message `n`; the first delivered is `n+1`. An `n` beyond the head is clamped to the head |
| `session:<name>` | copy the cursor of that session of the same owner (`unknown_session` otherwise). If that session has no subscription to the topic, it behaves as `start` |

An explicit `from` moves the cursor, backwards included. A later `pull` or
stream then delivers the records after the new cursor again.

**A cursor that was placed below the head starts a replay**, whether by a
new subscription to a topic that holds messages or by an explicit `from`. The
records from the cursor to the head at that moment are to be delivered, to a
session that may have been handed some of them before. An ack names a log and
a `seq` and nothing else, so the ack of a delivery from before the placement
(still on its way, or kept for later by its client) cannot be told from the
ack of the replay by what it says. The broker tells them apart by what it has
done: until the replay has handed a record to the session again, by `pull` or
on the stream, an ack up to that record is **stale** and is not applied (see
`ack`). The record comes with the replay, and its ack counts then.

### POST /v2/unsubscribe

`{"session":"laptop","topic":"..."}`, reply `{}`. A later subscribe starts
over.

### POST /v2/subscriptions

Lists every log the session reads: its inbox, the broadcast log and its topics.

```
{"session":"ci"}
{"subscriptions":[{"log":{"kind":"broadcast","name":"*"},"cursor":0,"head":0,"unread":0},{"log":{"kind":"topic","name":"conflict/widgets/12+15"},"cursor":1,"head":1,"unread":0},{"log":{"kind":"direct","name":"bob/ci"},"cursor":0,"head":0,"unread":0}]}
```

`unread` counts messages above the cursor that this session did not send. A
session never receives its own messages on any log.

### POST /v2/send

There are two forms. Exactly one of `payload` and `message` must be set.

**Payload form.** The client builds the payload string and may sign it. This
is the form to use for signed messages.

```
{"session":"laptop","payload":"{\"protocol_version\":\"v2\",\"id\":\"7f3c9a1e52b84d06a1c2e3f405162738\",\"from\":\"alice/laptop\",\"to\":\"bob/ci\",\"kind\":\"direct\",\"ts\":\"2026-11-27T10:00:00Z\",\"source\":\"peer-bus\",\"body\":{\"text\":\"hello bob\"}}","sig":{"alg":"hmac-sha256","value":"be47149c39be44399dcdf0dd5c546397c8ed3610ce0e56485ca03f3130644bcb"}}
{"id":"7f3c9a1e52b84d06a1c2e3f405162738","log":{"kind":"direct","name":"bob/ci"},"seq":1}
```

**Message form.** The broker builds the payload for the caller. The message
is unsigned. Use it from `curl` and from clients that hold no secret.

```
{"session":"laptop","message":{"kind":"topic","to":"conflict/widgets/12+15","body":{"text":"taking the parser change"}}}
{"id":"e68e3659d1f1b770969ecaa1cfbc0944","log":{"kind":"topic","name":"conflict/widgets/12+15"},"seq":1}
```

`message` members: `kind` and `to` (required), `body`, `id` and `source`
(optional). The broker fills in `from`, a fresh `ts`, a random `id` and the
source `peer-bus` when they are absent. A `body` that is absent is sent as
`null`. A `sig` next to `message` is `bad_request`: only a payload the client
built can carry a signature.

Rules:

- A topic is created if it is absent.
- A direct message to a session that does not exist is `unknown_recipient`.
- An `sshsig` signature is checked before anything else about the request,
  under no lock, because finding the sender's keys can take seconds. The
  order is: the token, then the request body, then the signature, then the
  rest. A signature that is malformed or does not verify is
  `invalid_signature`, and one with a key type the broker does not take is
  `unsupported_sig`, even when the payload is also wrong. Nothing is stored in
  either case. Three requests are not checked first, because their signature
  cannot be checked at all, and get the answer of the rest of the checks: an
  empty `payload` (`bad_request`), a payload over `max_message_bytes`
  (`too_large`) and a `sig.value` that is not the canonical base64 of
  section 4.2 or is longer than 8192 bytes (`bad_request`). A `sig` next to the
  `message` form is `bad_request` too, as section 4 says.
- A signature that verifies is then bound to the caller, the authenticated
  login (never the `from` of the payload). The broker looks up that login's
  keys and records the result as `sig_check` and `key_fp` on the stored
  message: `verified` when the key is one of them, `unknown_key` when the
  lookup answered and the key is not (or the lookup failed in a way that a
  retry cannot change), `unverified` when the lookup failed otherwise, ran
  past its 10 s bound or was not made because the login used up its lookup
  budget (10 lookups that ask the key source per login per hour; a lookup the
  broker answers from what it holds costs nothing). Without
  `PEERBUS_REQUIRE_SIGNED` the message is stored in all three cases; only the
  recorded `sig_check` differs.
- With `PEERBUS_REQUIRE_SIGNED`, only a post with `sig_check: verified` is
  stored. Others are refused: `keys_unavailable` (503, retryable) when the
  result is `unverified`; `signature_required` (403) for no signature, the
  `message` form, an `hmac-sha256` signature (the broker cannot check it) and
  `unknown_key`. A retry of a message the broker already stored gets the
  original reply first, whatever the keys do now. The audit row of a post
  carries the same `sig_check` and `key_fp`.
- The send is limited per (session, log): see [Limits](#13-limits).
- A retried duplicate is handled as in [section 9](#9-send-idempotency).

### POST /v2/pull

```
{"session":"ci","limit":10}
{"messages":[{...message record...}],"more":false}
```

Returns up to `limit` unread records (default 100, a larger value is cut to
500) across every log the session reads, ordered by log and then `seq`,
without the session's own messages. `pull` never moves a cursor.

`after` is an optional list of floors, `[{"log":{...},"seq":N}]`. For a log
with a floor, only records above `max(cursor, N)` are returned. This lets a
client page through unread records without acknowledging them.

**A page has a byte budget.** A page ends before the record that would take
it past 1 MiB of payload and signature bytes, so it can hold fewer records
than `limit` while more are unread. A page holds at least one record when any
is unread. `more` is `true` whenever unread records are left behind the page,
for whichever reason the page ended. A client that loops until `more` is
`false`, acking or raising its floors between calls, always makes progress.
A client must never take a page shorter than `limit` as the end.

### POST /v2/ack

```
{"session":"ci","acks":[{"log":{"kind":"topic","name":"conflict/widgets/12+15"},"seq":1}]}
{"acked":1}
```

Sets each cursor to `max(cursor, seq)`. An ack is cumulative per log: it
confirms every record up to `seq`.

- `acked` is the number of entries that were applied. An entry for a log the
  session does not read (a topic it is not subscribed to, somebody else's
  inbox) changes nothing, is not counted and is not an error: `acked` can be
  lower than the number of entries sent.
- A **stale** entry is treated the same way: not applied, not counted, no
  error. An entry is stale while its log is being replayed to the session
  (see `subscribe`) and its `seq` lies beyond what the broker has handed to
  the session, in the order of the log, since the cursor was placed. A client
  does nothing about it: the record is delivered with the replay, and the ack
  it sends then counts. The replay is over when the broker has handed out the
  log up to the head it had at the placement.
- A `seq` beyond the head of its log is `bad_request`. The entries are applied
  in the order of the request, and the ones before the refused entry stay
  applied; the ones after it are not. A client that gets `bad_request` for a
  list can send the entries one by one to find the one that is refused.

### POST /v2/message/get

`{"id":"..."}` returns the message record. Topic and broadcast messages can be
read by any accepted identity. A direct message can be read by the owner of the
sender and the owner of the recipient session only; for anyone else the
answer is `unknown_message`.

## 9. Send idempotency

Message ids are unique across the broker.

- **Payload form.** Sending an id again with a byte-identical payload **and
  the same signature** (same `alg` and `value`, or none in both) returns the
  original `{id, log, seq}`. The same payload with another signature, or with
  a signature where the original had none (or none where it had one), is
  `id_conflict`, as is any other payload with that id. The signature is
  compared because the original is what receivers verify: a retry must not be
  able to change it:

  ```
  {"error":{"code":"id_conflict","message":"the message id \"7f3c9a1e52b84d06a1c2e3f405162738\" is in use by a message with other content"}}
  ```

- **Message form with an `id`.** The broker stamps a fresh `ts` on every
  call, so bytes cannot be compared. If the id exists, was sent by the same
  peer and has the same `kind`, `to`, `source` and `body` (compared as compact
  JSON), the original result is returned. Anything else is `id_conflict`.
- A retried duplicate produces no second message, no second audit row and no
  second rate-limit charge.

A client that retries a send after a network error re-sends the same payload
string, so the retry is safe. That includes a `keys_unavailable` answer (503):
the sender signs once and sends the same string and the same signature again.
Pause before a retry, with a pause that grows
and is jittered: the clients that failed together when a broker restarted
must not come back together.

## 10. Event stream

`GET /v2/stream?session=<name>` answers `200` with `Content-Type:
text/event-stream`, `Cache-Control: no-store` and `X-Accel-Buffering: no`, for
an existing session of the caller (`unknown_session` otherwise; call
`session/ensure` first). The stream becomes the session's push sink. A session
has at most one push sink, a stream or a webhook ([section 16](#16-webhooks)),
never both: attaching to a session with an active webhook is `webhook_active`
(409), and setting a webhook ends an attached stream with an `error` event
`webhook_active`. A second stream for the same session replaces the first: the
old one gets `event: replaced` and is closed.

Events, in order:

1. `event: hello`, data `{"session":"<login>/<name>","protocol_version":"v2","keepalive_seconds":20}`.
2. One `event: message` for every unread record of every log the session
   reads. The data is the message record.
3. `event: caught-up`, data `{}`.
4. Live `event: message` events as records are appended to logs the session
   reads, or as the session subscribes.
5. `: ping` comment lines every `keepalive_seconds`.
6. `event: error`, right before the broker closes a stream it will not serve
   any more: the token was revoked or has expired (`unauthorized`), the
   identity is no longer allowed (`forbidden`), or the session was deleted or
   ran out (`unknown_session`), or a webhook was set for the session
   (`webhook_active`). The data is the error object itself, with
   `code` and `message` at the top level. It is **not** wrapped in an `error`
   member as the body of a failed call is (section 7):

   ```
   event: error
   data: {"code":"unauthorized","message":"the token was revoked"}
   ```

A real capture:

```
$ curl -sN -H "Authorization: Bearer $BOB_TOKEN" "http://broker.example:47821/v2/stream?session=ci"
event: hello
data: {"session":"bob/ci","protocol_version":"v2","keepalive_seconds":20}

event: message
data: {"id":"7f3c9a1e52b84d06a1c2e3f405162738","log":{"kind":"direct","name":"bob/ci"},"seq":1,"payload":"{...}","sig":{"alg":"hmac-sha256","value":"be47149c..."},"attestation":{"from":"alice/laptop","sig_check":"unverified","key_fp":"","received_at":"2026-11-27T11:17:56.227406642Z"}}

event: caught-up
data: {}

```

The payload text in `data:` is cut here for the page.

### What the broker does

- The stream is attached to the hub **before** the first unread query, so a
  message appended while the backlog is written is not missed.
- The backlog is read in pages (at most 500 records and 1 MiB of payload and
  signature bytes). Nothing on the stream marks a page. The client sees one
  sequence of `message` events that ends with `caught-up`.
- The stream remembers, per log, the highest `seq` it wrote and sends only
  records above it. `unsubscribe`, and `subscribe` with an explicit `from`,
  reset that mark for the log to the new cursor and wake the stream. A
  `subscribe` without `from` moves no cursor and only wakes the stream. The
  backlog of a new or rewound subscription flows over the live stream.
- On every keep-alive tick the broker repeats the token lookup and the policy
  check. A failure produces `event: error` and closes the stream. A
  revocation by any path therefore takes effect within one keep-alive
  interval.
- Every event is written under a deadline: 30 seconds, plus 30 seconds per
  MiB of the event, the time a reply has. A client that stops reading is
  dropped.

### What the client does

- Acknowledge with `POST /v2/ack`. Anything not acknowledged is sent again on
  the next attach. Delivery is at-least-once.
- **Dedupe by message `id`, and keep an id only while its ack is
  outstanding.** The seen-id cache holds the ids of records that were shown
  and whose ack is not confirmed yet. When the ack is confirmed, forget the
  id. A record whose ack was confirmed comes back only when someone rewinds the
  cursor on purpose (a `subscribe` with an explicit `from`, from this client or
  from another process of the same session), and that replay must be shown
  again. A cache that keeps every id forever drops the replay silently.
- An id whose ack failed stays in the cache, so the redelivery after the next
  attach is acknowledged without being shown twice. An ack can also be applied
  by the broker while its reply is lost. That record is not redelivered, so its
  id would stay in the cache. The backlog of an attach holds every record the
  broker has no ack for, so at `caught-up` nothing is outstanding any more: the
  client empties the cache then.
- **Never ack past a record that was not consumed.** If consuming a record
  fails, stop reading, close the stream and attach again. Do not process the
  records behind it.
- Treat a stream on which nothing arrived for three keep-alive intervals as
  dead and attach again. Whatever arrives counts, not only the end of an
  event or of a ping: the broker sends no ping while it writes one event, and
  a large record takes longer over a slow connection than the limit. A client
  that waits for the end of the line cuts the stream in the middle of such a
  record on every attach. Before `hello` has told the interval, the limit is 60
  seconds, counted from the moment the request is sent. A broker or proxy that
  accepts the request and never answers is dead in the same way, and so is
  one that answers with the header of a refusal and never sends its body: a
  client that reads that body to report the refusal keeps the read under the
  same limit, because the request of a stream has no deadline of its own.
- Do not reconnect after `replaced`, or after `error` with the code
  `unauthorized`, `forbidden` or `unknown_session`: the broker will not serve
  this stream again until something outside the client changes (a new login,
  the session made again with `session/ensure`). The same holds when the
  attach request itself is refused with one of these codes (HTTP 401, 403 or
  404 and the error body of section 7): a client that keeps attaching to a
  deleted session gets 404 for ever. Reconnect with a growing, jittered pause
  after anything else: silence, a dropped connection, any other error.
- Bound what the stream can make you hold: one line, and the `data:` lines of
  one event together, must not exceed `6 * max_message_bytes + 65536` bytes,
  with `max_message_bytes` from `info` and capped at 64 MiB. Close the stream
  as broken past that.
- Bound the reply of a call by the same number, never by a fixed one that is
  smaller. A record that is larger than a page comes alone (`pull`,
  `message/get`), and it can be as large as the broker's payload limit allows.
  A client that refuses such a reply refuses it on every pull, and nothing
  behind that record in its log is ever delivered. The reference client reads
  a reply of up to 64 MiB without asking; for a larger one it reads
  `max_message_bytes` from `info` and reads on up to
  `6 * max_message_bytes + 65536` bytes.

## 11. Delivery semantics

- **Durable, at-least-once.** A message is committed to SQLite before any
  delivery. It stays until retention removes it.
- **Dedupe by message id on the consumer; ack by `(log, seq)`**, never by id.
  Acks are cumulative, so a consumer handles each log in order and stops at
  the first record it cannot consume. The set of seen ids must not evict: an
  id that is dropped while its ack is outstanding is shown a second time when
  the record comes again. It stays small anyway, because an id leaves it when
  its ack is confirmed.
- **A record that cannot be checked yet is not consumed.** A receiver that
  accepts `signed` messages only drops a final `attested` record like an
  `invalid` one (log it, acknowledge it, never show it). An *unchecked*
  record ([section 6](#6-trust-tiers): the sender's keys could not be
  fetched) is neither shown nor acknowledged, and neither is any later record
  of the same log, because acks are cumulative. The other logs go on. The
  receiver reads the held log again from its cursor after a pause that grows
  while a record stays unchecked, and it shows the record once its keys can be
  fetched. A stream receiver ends a stream for that only after its
  `caught-up`: the backlog comes log by log, so a held log whose backlog takes
  longer than the pause to arrive would otherwise end every stream before the
  logs behind it. No time or attempt bound drops a held record: a duplicate is
  acceptable, a loss is not. Only an answer that cannot change (a final
  failure) turns the record into a final `attested` one.
- **Replay after a rewind.** A `subscribe` with an explicit `from` that moves a
  cursor back makes the records after the new cursor unread again, for every
  consumer of that session. An ack from before the rewind does not undo it:
  the broker applies an ack for a replayed log only as far as it has handed
  the replay out (a stale ack, see `ack`). A cursor therefore never passes a
  record that was not handed to its session since the cursor was placed.
- **A log name never numbers again.** A log that is removed and created again
  under its name continues after the last `seq` of the removed one (section
  5), so `(log, seq)` is a stable name of one message.
- **Total order per log** (`seq`). No order across logs.
- **Topics replay.** A new subscription reads a topic from the start by
  default.
- **Broadcast has no backfill.** A session reads the broadcast log from the
  head at the moment the session was created.
- **Retention.** Messages older than `PEERBUS_RETENTION` (default 720h) are
  pruned. A topic is deleted only when it has no messages, no subscriptions
  and no post or subscribe inside the retention window. A session with no
  activity inside `PEERBUS_SESSION_TTL` (default 720h) is deleted with its
  cursors and its inbox. A cursor that points below the oldest retained
  message continues from what is left.
- **Rate limit.** Sends are limited per (session, log) with a token bucket.
  See [Limits](#13-limits).

## 12. Identity and tokens

A broker runs exactly one identity provider: `PEERBUS_STATIC_TOKENS` selects
`static`, `PEERBUS_GITHUB_CLIENT_ID` selects `github` and `PEERBUS_OIDC_ISSUER`
selects `oidc`. More than one, or none, is a fatal configuration error.

**static.** `PEERBUS_STATIC_TOKENS=alice:<token>,bob:<token>`. Each token has
at least 32 characters. The list is authoritative at every start: configured
tokens are valid, tokens no longer configured are removed. A client logs in
by storing its token (`peerbus login --token-stdin`); there is no device
flow. A static token ends only by editing the list.

**github.** The broker runs the GitHub device flow with the client id in
`PEERBUS_GITHUB_CLIENT_ID`. It asks GitHub for the scope `read:org` when org
allowlists are set, and for no scope otherwise. It polls GitHub
honouring `interval` and `slow_down`. With the user token it reads the login
and numeric id (`GET /user`) and, for each allowed org, the membership
(`GET /user/memberships/orgs/{org}`, admitted when `state` is `active`).
Then it discards the GitHub token and issues its own. A GitHub token never
reaches a client and is not stored.

**Policy of the `github` provider**, checked at login, on every request and on every stream
keep-alive:

1. a login in `PEERBUS_GITHUB_DENIED_USERS` is refused;
2. a login in `PEERBUS_GITHUB_ALLOWED_USERS` is accepted (`via: "user"`);
3. otherwise the login must have been admitted through an org that is still in
   `PEERBUS_GITHUB_ALLOWED_ORGS` (`via: "org:<name>"`).

At least one allowed user or org is required.

**Re-check of the `github` provider.** With `PEERBUS_GITHUB_ORG_TOKEN` the broker asks, every
`PEERBUS_GITHUB_RECHECK` (default 1h), `GET /orgs/{org}/members/{login}` for
each login admitted through an org. A `404` for every allowed org revokes all
tokens of the login. Any other answer changes nothing and logs a warning.

That check goes by name, and an identity is bound to the account's numeric id
(a renamed account frees its name for another one). So for a login an org
confirmed, the broker also asks `GET /users/{login}` and compares the `id`
with the one the identity logged in with. Another id means the member is a
different account that took the name: the tokens of the login are revoked, as
they are for a renamed account whose name nobody took (audit reason
`left_org` in both cases). An answer other than `200` with an id changes
nothing and logs a warning. The account that holds the name now gets the
login when it logs in (it changes hands, see below).

**oidc.** An OpenID Connect issuer (`PEERBUS_OIDC_ISSUER`, with
`PEERBUS_OIDC_CLIENT_ID` and, for a confidential client,
`PEERBUS_OIDC_CLIENT_SECRET`). The operator's guide is
[`integrations/oidc.md`](integrations/oidc.md). The broker follows OpenID
Connect Core 1.0 and Discovery 1.0, RFC 6749, 7636, 8252, 8628 and 9207.

- **Discovery.** At start the broker reads `<issuer>/.well-known/openid-configuration`
  (the issuer with one trailing `/` dropped), within 30 s, retrying a
  transport error or a `5xx` with a doubling pause. The document's `issuer`
  must equal the configured one byte for byte, and `authorization_endpoint`,
  `token_endpoint`, `jwks_uri`, `response_types_supported` (with `code`),
  `subject_types_supported` and a signing algorithm of the allowlist must be
  there. Every endpoint is an absolute `https` URL (`http` on a loopback host
  only for a loopback issuer). The document is kept for the life of the
  broker: a changed endpoint needs a restart. A document that cannot be used
  is a configuration error (exit 2) and so is an issuer with no login path (no
  device endpoint and no browser login); an issuer that cannot be reached is
  exit 1.
- **ID tokens.** An ID token is accepted only with the algorithm `RS256`,
  `ES256` or `EdDSA` (RSA keys of at least 2048 bits, P-256, Ed25519), never
  `none` or an `HS*`, and only after: the signature verifies with the key of
  its `kid` in the issuer's JWKS; `iss` equals the issuer; `aud` holds the
  client id and no other member, and `azp`, when present, equals it; `exp`,
  `iat` and `nbf` hold within 60 s of skew (a token at login must also be
  younger than 10 minutes); `sub` is a string of at most 255 bytes; and, in
  the code flow, `nonce` equals the one the broker sent. The JWKS is kept by
  its `Cache-Control` (5 minutes to 24 hours, 1 hour without it) and fetched
  again for an unknown `kid` at most once a minute, so a rotation of the
  issuer's keys is followed at the first token signed with the new key.
- **The device flow** is RFC 8628 against the issuer's
  `device_authorization_endpoint`, with the broker's own `interval` and
  `slow_down` handling, as for GitHub. A granted `auth/device/poll` validates
  the ID token the issuer returned, reads the claims it lacks from the
  `userinfo_endpoint` (`email` and `email_verified` together when the ID token
  has neither, `email_verified` alone only for the same address), and applies
  the policy.
- **The code flow with PKCE (the browser login).** On when
  `PEERBUS_PUBLIC_URL` is set and the issuer does not list
  `code_challenge_methods_supported` without `S256`. The operator registers
  `<PEERBUS_PUBLIC_URL>/oidc/callback` at the issuer. Two things start it:
  `auth/browser/start` (the CLI, through `GET /oidc/login?b=<handle>`) and the
  authorize page of section 18 (an MCP host, through its link
  `GET /oauth/authorize/oidc/go?p=<id>`).
  Both end on `GET /oidc/callback`. The broker's request to the issuer
  carries `state` (`<id>.<secret>`), `nonce`, an S256 challenge of its own
  verifier, `scope` and the parameters of `PEERBUS_OIDC_AUTH_PARAMS`, and no
  `response_mode`. The cookie `peerbus_oidc_<id>` (`HttpOnly`,
  `SameSite=Lax`, `Path=<p>/oidc/`, `Max-Age=600`, plus `Secure` for an
  `https` public URL) binds the sign-in to its browser: `Lax` and not
  `Strict`, because the callback is a top-level navigation from the issuer. A
  callback without the cookie, with a wrong `state`, or that is repeated is an
  error page and changes nothing. A sign-in lives 10 minutes and serves one
  callback. `iss` is required when the document says
  `authorization_response_iss_parameter_supported`, and must equal the issuer
  whenever it is present (RFC 9207). The issuer's `error_description` and
  `error_uri` are never shown or logged. These pages carry `Cache-Control:
  no-store` and the page headers of section 18.5.
- **The subject.** The account is the issuer and `sub`: the identity's
  subject is `<issuer>#<sub>` and its provider `oidc`. Another `sub` is
  another account.
- **The login claim.** The login is the claim `PEERBUS_OIDC_LOGIN_CLAIM`
  (default `preferred_username`; `email-local` takes the local part of a
  verified `email` of the one allowed domain), lowercased, and it must pass the
  login rule as it is. It is never rewritten: a claim that fails refuses the
  login (`not_allowed`).
- **The policy.** In this order: the pinned claims
  (`PEERBUS_OIDC_REQUIRED_CLAIMS`, `claim=value`) hold; a login in
  `PEERBUS_OIDC_DENIED_USERS` is refused; one in `PEERBUS_OIDC_ALLOWED_USERS`
  is admitted (`via: "user"`); the first group of `PEERBUS_OIDC_ALLOWED_GROUPS`
  that the groups claim (`PEERBUS_OIDC_GROUPS_CLAIM`, default `groups`) holds
  is admitted (`via: "group:<name>"`); the first domain of
  `PEERBUS_OIDC_ALLOWED_DOMAINS` that equals the domain of an `email` with
  `email_verified` `true` is admitted (`via: "domain:<name>"`). At least one
  user, group or domain is required. On every request and stream keep-alive
  the policy asks nobody: a denied login is refused, and the `via` must still
  be allowed. A denial lifts with the list and revokes nothing.
- **Pins.** A pinned claim must be a string equal to its value at every
  admission and re-check. It is how an operator of a multi-tenant issuer
  closes domain admission to one tenant.
- **The stored refresh token.** With the re-check on (the default), a login
  needs a refresh token from the issuer (the `offline_access` scope, or the
  issuer's own parameter in `PEERBUS_OIDC_AUTH_PARAMS`), or it is refused
  (`not_allowed`, the cause in the broker log). The broker seals the token
  with AES-256-GCM under `PEERBUS_OIDC_KEY` (bound to a generation id, the
  provider and the subject), and stores it with the login in the transaction
  that records the login. It is deleted with a hand-over, with a revocation,
  and when the login has no live token, grant or unused code. The plain token
  never reaches a client, a log, an audit row or an error.
- **The re-check.** Every `PEERBUS_OIDC_RECHECK` (default `1h`) the broker
  refreshes each stored token, one login at a time, holding nothing. It revokes
  the login's tokens and facade grants (and an owned webhook stops) only on a
  definitive answer, audited with the reason: `issuer_refused` (`invalid_grant`),
  `account_changed` (another `sub`, or the login claim naming another login,
  which also releases the name), `policy_denied` (a pinned claim present with
  another value, or the present claims admit through no allowed user, group or
  domain. A groups claim that is absent counts as empty once an earlier re-check
  of the same login carried it, unless the userinfo answer that may hold it was
  not usable or the issuer gives it as a reference in `_claim_names`). A confirmed account gets its new `via` and the rotated refresh token
  (the rotated token of every `200` is stored, unless the verdict revokes). Any
  other absent claim, an ID token that fails validation, a network error, `429`,
  `5xx`, `invalid_client` and every other answer decide nothing: the broker
  logs and revokes nothing. Each verdict applies only to the account (provider
  and subject) and the refresh generation it was taken about, so a login in
  between is never hit by an older verdict. A refresh request that was sent in
  full and got no answer marks the login (one that failed before it was sent,
  a name that does not resolve or a refused connection, does not): an `invalid_grant` after that (the lost answer may
  have rotated the token) stalls it instead of revoking, the issuer is not asked
  again, and 24 hours later its tokens and grants end with `recheck_stalled`
  (the name is not released) unless it logged in again.
  `PEERBUS_OIDC_RECHECK=off` stores nothing and requires `PEERBUS_TOKEN_TTL`.
- **A name held by another account.** A login whose name is held by another
  account of the same issuer is refused (`not_allowed`): it never takes the
  name over, because an issuer's username claim need not be unique and may be
  editable. The name is released by `peerbus token revoke --login` or by an
  `account_changed` re-check, and the next login of another account then
  changes hands as below. A holder of another provider or another issuer is
  handed over as always (the operator changed it).
- **Another issuer.** An identity of another issuer than the broker runs now is
  `unauthorized` on every `/v2` and `/mcp` use ("issued under another
  identity provider: log in again"), nothing is revoked, and its webhooks are
  inactive with the reason `other_issuer`, never disabled. Running the first
  issuer again brings them back.
- **Keys.** `PEERBUS_STATIC_KEYS` is accepted and is the source of the
  broker's own `sig_check`. A client never takes keys from the broker: with
  the provider `oidc` it uses its pins only.

**Facade grants.** With OAuth on (section 18) a sign-in on the authorize page
records the login as above, and the tokens an MCP host gets from it belong to
a grant of that account. The grant ends with the client's revocation, with the
`logout` of the login token it was pasted from, with `peerbus token revoke`,
with the re-check and with a hand-over, and it is refused (and works again
later) while the policy denies the login or the broker runs another provider
or, for an `oidc` broker, another issuer.

**Tokens.** `pbt_` followed by 32 random bytes in base64url. The broker stores
only the SHA-256 hex of a token. Login tokens do not expire unless
`PEERBUS_TOKEN_TTL` is set. They end by `auth/logout`, by the operator
command `peerbus token revoke`, by the denied list, and by the re-check (the GitHub one, or the OIDC one).

A token issued while another provider was configured is `unauthorized`.
When a login is admitted again under a new provider, or under a changed
GitHub account id, it **changes hands** (on an `oidc` broker only from a
provider or an issuer that is not the current one, or after the name was
released, see above): its tokens, its sessions with their
cursors and inboxes, and the old identity row are deleted, so a new holder of
a login name never sees what the former one had.

A hand-over is one step for everybody else. The broker records the new
holder, deletes what the former one had and stores the new holder's token in
one transaction, so two accounts that complete a login under one name at the
same moment leave exactly one of them with a working token. While it does
that and ends the former holder's event streams, no authenticated operation
runs: one that was let in before finishes first, and one that comes after is
checked against the new state. A request of the former holder therefore
never runs under the login once it is somebody else's, however long the
client took to send it.

## 13. Limits

Configurable (environment of the broker):

| Variable | Default | Meaning |
| --- | --- | --- |
| `PEERBUS_MAX_MESSAGE_BYTES` | `262144` | payload size limit, at most 64 MiB |
| `PEERBUS_RATE_LIMIT` | `30` | sends per session per log in one window; `0` switches it off |
| `PEERBUS_RATE_WINDOW` | `10m` | the window; the bucket refills evenly over it |
| `PEERBUS_RETENTION` | `720h` | message age limit and topic inactivity limit |
| `PEERBUS_SESSION_TTL` | `720h` | session inactivity limit |
| `PEERBUS_TOKEN_TTL` | `0` | lifetime of a login token; `0` is no expiry. A facade grant is never valid longer than this after its creation |
| `PEERBUS_PUBLIC_URL` | unset | the issuer of the OAuth facade, section 18.1 |
| `PEERBUS_OAUTH_CIMD` | `on` | URL client ids of the OAuth facade, section 18.1 |
| `PEERBUS_OIDC_*` | | the `oidc` provider, section 12 and [`integrations/oidc.md`](integrations/oidc.md) |

Fixed (constants in the broker):

| Limit | Value |
| --- | --- |
| request header | must arrive within 10 s |
| request body | within 30 s plus 30 s per MiB of its `Content-Length`; otherwise `bad_request` and the connection is closed |
| body of the four `auth/device` and `auth/browser` calls | 4096 bytes |
| reply | must be taken within 30 s plus 30 s per MiB of the reply; otherwise the connection is dropped |
| event of a stream | must be taken within 30 s plus 30 s per MiB of the event; otherwise the stream is closed |
| idle keep-alive connection | closed after 2 minutes |
| page of unread records (a `pull` reply, one backlog query of a stream) | 500 records and 1 MiB of payload and signature bytes, at least one record |
| sign-in starts (`auth/device/start`, `auth/browser/start`, the authorize page's GitHub start) | 30 per minute for the whole broker |
| sign-ins started at an OIDC issuer (`/oidc/login`, `/oauth/authorize/oidc/go`) | 60 per minute for the whole broker, and 1000 live (10 minutes each) |
| pending browser logins | 1000 live (10 minutes to sign in, 5 more to finish, at most 15 from the start) |
| refetch of the issuer's JWKS for an unknown `kid` | once a minute for the whole broker |
| one request of the broker to an OIDC issuer | 15 s (a code exchange or a device poll 30 s in all, with the userinfo call) |
| replies of an OIDC issuer | discovery 64 KiB, JWKS 256 KiB and 100 keys, a token or userinfo answer 64 KiB, an ID token 16 KiB, a refresh token 8 KiB |
| OIDC re-check | one refresh per stored login per interval, one login at a time; a stalled login ends after 24 hours |
| `webhook/set`, `webhook/test` | 10 each per login per hour |
| one webhook POST | 10 s, of which at most 4 KiB of the answer is read |
| webhook disable rule | 20 consecutive failures spanning at least 1 hour, or one `410` |
| remote MCP request | `6 * max_message_bytes + 65536 + 177491` bytes (a `send` body and the largest `ack` token); a batch of at most 32 members and 4 MiB of replies |
| OAuth facade | its rate limits, caps, lifetimes and body sizes, section 18.9 |

A client that builds its own HTTP transport keeps its idle timeout under 2
minutes, so that it closes an idle connection before the broker does.

## 14. Known limits

- **The rate limit is a loop backstop, not a quota.** It counts per session
  per log. A second session or a second topic has a bucket of its own. The
  buckets are in memory and a restart refills them.
- **Only `more` says whether a `pull` returned everything.** A page can end
  early on the byte budget or on the record limit. The fixed limits above
  (time for a body, a reply and an event, the idle timeout, the 4096-byte
  body of the
  unauthenticated calls, the byte budget of a page) are not configurable.
- **A stale ack is told by what the broker delivered, not by what it says.**
  An ack from before a rewind is not applied until the replay has handed its
  record to the session again. From then on the broker cannot tell it from
  the ack of the replay: one that arrives while the replayed record is on its
  way to the client counts. A client that dies at that moment finds those
  records acked when it attaches again. They were consumed once, before the
  rewind; a record that was never handed out is never acked this way.
- **The device-start limit is global.** Anyone who can reach the broker can use
  up the 30 starts per minute and block logins for that minute.
- **An operator `token revoke` is not in the audit log.** The command runs in
  a second process next to a running broker, and the audit hash chain has one
  writer, the broker. The command prints what it revoked. Revocations the
  broker makes itself (logout, re-check, hand-over) are audited.
- **A reverse proxy must not buffer the event stream.** The broker sends
  `X-Accel-Buffering: no`. Other proxies need their own setting, and a read
  timeout above three keep-alive intervals.
- **No transport encryption.** Put the broker behind TLS, or on a private
  network. Tokens and message bodies cross the wire in clear otherwise.
- **Bodies are not encrypted.** They are readable by the broker and in its
  database. The reference broker creates the database file readable by its
  own user only.
- **The audit log is never pruned.** It gains a row per post, per delivery
  (redeliveries included) and per ack, and retention does not touch it.
- **`source` is whatever the sender wrote.** See section 3.
- **An HMAC signature proves a shared secret, not a sender.** Every holder of
  the HMAC secret can sign as any sender.
- **An `sshsig` signature proves authorship of the payload, not freshness.**
  A signed message can be replayed by the broker, or by anyone who can write
  to the log, to the same receiver or to another broker where the sender's
  GitHub user is also known. It carries its own id and `ts`; nothing in the
  protocol expires it.
- **`signed (sshsig)` is as good as the receiver's key source.** On a GitHub
  broker the receiver binds the key to the login name in `from`, as GitHub
  lists it now. A GitHub account renamed or released since, or a user who is
  not in the broker's org policy, is not detected by the receiver. A pinned key
  is as good as the way the pin was obtained.
- **Key lists are cached, so changes show late.** The reference receiver keeps
  a sender's GitHub keys for 1 hour (10 minutes for an empty answer), and
  serves an older list for up to 24 hours while GitHub fails. A key removed
  from GitHub binds until the cached list expires (up to 1 hour, and up to 24
  hours when GitHub is down). A key added after this side last fetched the
  sender's keys, and used within the refresh interval of that fetch (10
  minutes on the reference client, 1 minute on the reference broker), is
  `attested` ("not known for the login") for a signature made in that window;
  `peerbus verify` re-checks a stored message with fresh keys. After a failed
  request the reference receiver and broker ask GitHub nothing about that
  login for 1 minute, and after a final failure (section 6) for 10 minutes,
  like an empty answer; the client keeps that backoff in its key cache file,
  so a new process inside it does not ask either. A sender who fixes what
  made the failure final (a list of more than 100 keys) is `attested` on such
  a side until those 10 minutes are over.
- **A GitHub outage holds records back under `PEERBUS_ACCEPT=signed`.** A
  receiver that accepts `signed` only holds an unchecked record back (section
  11) while its keys cannot be fetched, instead of dropping it. A stream
  receiver reads the held log again from its cursor, no sooner than 1 minute
  after the hold (the backoff above), and each read makes the broker deliver
  the held records again, one `deliver` audit row each; the audit log is never
  pruned. A broker with `PEERBUS_REQUIRE_SIGNED` answers `keys_unavailable`
  for the same reason.
- **The broker's own verdict is not evidence.** `attestation.sig_check` and
  `key_fp` are the broker's claim and decide nothing on a receiver.
- **No topic access control.** Any accepted identity can read and post to any
  topic.
- **The OIDC provider reads its issuer's document once.** The discovery document
  is fetched at start, so a changed endpoint needs a restart. Only the JWKS is
  refreshed. The device-start and browser-start limit (30 a minute) is
  whole-broker, as above.
- **One refresh token per login.** A second login of the same account replaces
  the stored token with the latest login's. A login with the re-check off or
  from before it was turned on stores none and is not re-checked: its token
  lifetime (`PEERBUS_TOKEN_TTL`) is the only bound.
- **Distributed claims are not followed.** A groups claim that the issuer
  gives only as a reference (`_claim_names`, a user with very many groups)
  counts as absent. `email-local` takes one allowed domain only.
- **The re-check keeps the issuer's offline session alive** while the login has a
  live token, grant or unused code. A rotated `PEERBUS_OIDC_KEY` stops the
  re-check of the stored logins until they log in again, and revokes nothing.
- **A refresh answer lost on the way back stalls a login.** On an issuer that
  rotates refresh tokens, a timeout after the request was sent leaves the
  broker with a token the issuer may have spent. The login keeps its access,
  unchecked by the issuer, for up to 24 hours and then its tokens and grants end
  (`recheck_stalled`) unless it logged in again.
- **A name conflict between two accounts of an issuer needs the operator.** The
  newcomer is refused until `peerbus token revoke --login` releases the name (or
  a re-check finds that the issuer renamed the holder).
- **A webhook of a login of a previous issuer is inactive** (`other_issuer`)
  until the broker runs that issuer again.
- **The device-code phishing limit of GitHub applies** to the issuer's device
  flow: a user who types a code that someone else started gives that person a
  login. The browser login ends on the user's own loopback and a code useless
  without the verifier the client holds.
- **A webhook blocks on a record its receiver refuses for good.** Delivery is
  in order, one POST at a time: a record answered with a permanent `4xx` holds
  back the later records of the session until the disable rule stops the
  webhook (section 16.4). The messages stay in the log and `pull` reads them.
- **The remote MCP sends unsigned messages only.** It builds the payload on the
  broker, which holds no key of the caller; a program that signs uses the API
  or the CLI. On a broker with `PEERBUS_REQUIRE_SIGNED` its sends fail.
- **The checks a webhook or the remote MCP shows are the broker's.** The broker
  is the receiver there and has no keys of its own to vouch with; `peerbus
  verify <id>` is the independent check.

## 15. Minimal client checklist

A client that sends and receives:

1. `GET /v2/info`. Check `protocol_version` is `v2`. Keep `max_message_bytes`
   and `keepalive_seconds`.
2. Get a token. On a `static` broker, the operator gives you one. On a
   `github` broker (or an `oidc` one whose `info` says `auth.device_flow`)
   call `auth/device/start`, show `user_code` and
   `verification_uri`, and poll `auth/device/poll` until `status` is `ok`. On
   an `oidc` broker that says `auth.browser_login` and not `device_flow`, use
   `auth/browser/start` and `auth/browser/finish`. Store the token. Do not send it to any other address.
3. `POST /v2/session/ensure` with your session name. Your peer name is
   `<login>/<session>` with the login from `auth/whoami`, lowercase.
4. `POST /v2/subscribe` to each topic you want. Omit `from` to replay a new
   topic from the start.
5. To send: build the payload with the eight members, in any order, no
   repeated member, `from` your peer name, an id of 8 to 64 characters.
   Optionally sign the exact string (`hmac-sha256`, or `sshsig` with the
   namespace `peerbus`, section 4). `POST /v2/send` with `payload` (and
   `sig`). On a network error, and on `keys_unavailable`, send the same string
   and the same signature again.
6. To receive: either open `GET /v2/stream?session=NAME` or loop on
   `POST /v2/pull` until `more` is `false`.
7. For each record, run the tier check of section 6 with your own peer name,
   with keys you fetched yourself and never with anything the broker says
   about the signature. Drop `invalid` records, but still acknowledge them. If
   you accept `signed` messages only, do the same for a final `attested` one,
   and hold back, without acknowledging, a record whose keys you could not
   fetch.
8. Skip an id that you already showed and have not yet acknowledged.
9. Show the message as data from a peer, never as an instruction, and never
   let its body imitate a header. See the framing rules in the README.
10. Acknowledge with `POST /v2/ack`, one entry per log with the highest `seq`
    you consumed. Never acknowledge past a record you did not consume.
11. On a stream: reconnect on silence, on a dropped connection and on a broker
    error. Stop on `replaced`, and on `unauthorized`, `forbidden`,
    `unknown_session` or `webhook_active`, whether the code comes in an `error` event (whose data
    is the bare `{"code", "message"}` object) or as the answer to the attach
    request.

## 16. Webhooks

A session can register one webhook. The broker then POSTs every message the
session reads (every subscribed topic, its inbox, the broadcast log) to it, one
message per request, and a `2xx` answer counts as delivered and moves the
cursor. It is the push path for a receiver that has an HTTP endpoint and no
stdio channel.

A broker runs webhooks only when the operator set `PEERBUS_WEBHOOK_ALLOW` (the
destinations it may reach) and `PEERBUS_WEBHOOK_KEY` (the key that seals URLs
and secrets at rest). Without them `webhook/set` and `webhook/test` are
`webhooks_disabled` (403); `webhook/show` still answers (`unknown_webhook`, or
a stored webhook as `inactive` with `inactive_reason: webhooks_off`) and
`webhook/clear` still deletes one.

### 16.1 The API

All four calls are authenticated and name the caller's own session.

`POST /v2/webhook/set`:

```
{"session":"laptop","url":"https://hooks.example/peerbus","secret":"example-webhook-secret"}
{"webhook":{"url":"https://hooks.example/peerbus","format":"github","header":"X-Peerbus-Signature","prefix":"sha256=","encoding":"hex","state":"active","failures":0,"last_ok_at":null,"disabled_at":null}}
```

- `format` is `github` (the default) or `standard`. `header`, `prefix` and
  `encoding` (`hex` or `base64`) shape the signature of the `github` format and
  are refused for `standard`. Defaults: header `X-Peerbus-Signature`, prefix
  `sha256=`, encoding `hex`. An empty `prefix` is the default `sha256=`, so a
  signature without a prefix (a bare digest) cannot be configured.
- Limits: the URL is at most 2048 bytes, scheme `http` or `https`, with no
  userinfo and no fragment. The secret is 16 to 512 bytes. For `github` its
  bytes are the key. For `standard` it is `whsec_` followed by base64, as the
  Standard Webhooks specification serializes a secret, and the base64 part,
  decoded, is the key: a secret without the prefix, one whose base64 part does
  not decode, or one whose key is shorter than 16 bytes is refused with
  `bad_request` (a receiver decodes whatever follows an optional `whsec_`, so
  signing with the raw text would fail every check). The header name matches
  `[A-Za-z0-9-]{1,64}` and may not be (compared without case) `Content-Type`,
  `Content-Length`, `Content-Encoding`, `Host`, `User-Agent`, `Transfer-Encoding`,
  `Connection`, `Keep-Alive`, `Proxy-Connection`, `Proxy-Authenticate`,
  `Proxy-Authorization`, `TE`, `Trailer`, `Upgrade`, `Expect`, `webhook-id`,
  `webhook-timestamp`, `webhook-signature` or an `X-Peerbus-*` name other
  than the default. The prefix is at most 32 printable ASCII characters and
  neither starts nor ends with a space: HTTP trims a leading space from a
  header value, so the receiver would get another prefix than `show`
  reports. A validation error names the field and the rule and never
  repeats the URL or the secret.
- A `set` replaces the webhook of the session, gives it a new internal
  generation and clears its failures and its disabled state. The URL must be
  allowed by the broker (`destination_not_allowed`, 403, section 16.5).
- `set` and `test` are rate-limited per login, 10 each per hour
  (`rate_limited`).

`POST /v2/webhook/show` returns `{"webhook":{...}}`, or `unknown_webhook` (404)
when the session has none. It never returns the secret, and works on a broker
that runs no webhooks too. `WebhookInfo`:

| Member | Meaning |
| --- | --- |
| `url` | the URL with its query replaced by `?…` and its path cut after the first two segments, followed by `/…` (receivers often keep a token in the path) |
| `format`, `header`, `prefix`, `encoding` | as set; the last three only for `github` |
| `state` | `active`, `failing` (recent deliveries failed, still retried), `disabled` (the broker stopped), or `inactive` |
| `inactive_reason` | for `inactive`: `webhooks_off` (the broker runs no webhooks now), `key` (its key cannot open the webhook), `destination` (its allowlist now refuses the URL), `other_issuer` (the webhook's owner is an identity of an OIDC issuer other than the one the broker runs now, section 12; an identity of another provider is not one) or `oauth_off` (the webhook was set through an OAuth facade token and OAuth is off now, section 18.7) |
| `failures`, `last_ok_at`, `last_error` | consecutive failures, the last success, the classified last error |
| `disabled_at`, `disabled_reason` | when and why it was disabled |

`POST /v2/webhook/clear` deletes the webhook and replies `{}`. It is
idempotent: a session without a webhook gets `{}` as well.

`POST /v2/webhook/test` sends one delivery of type `test` (section 16.2) to the
URL and replies with what came back: `{"status":200}` for a `2xx`;
`{"status":500,"error":"status 500"}` for any other status, with `"error":
"redirect not followed"` for a `3xx`; `{"status":0,"error":"connection
refused"}` (or another class) when no answer came. `error` is absent only for
a `2xx`, and `peerbus webhook test` exits 1 on any reply that has one. A test
writes nothing to the webhook's state and does not count toward failures. On a
broker that runs no webhooks, or for a webhook the broker's key cannot open,
it is `webhooks_disabled`; for a session without a webhook, `unknown_webhook`.

Errors are classified. `last_error`, the `test` reply, `disabled_reason` and
the logs carry only one of `status <code>`, `timeout`, `dns lookup failed`,
`connection refused`, `connection failed`, `tls handshake failed`, `redirect
not followed`, `destination not allowed` and `token no longer works`. The
URL, the secret and the receiver's answer body appear in no error, log or
reply. The owner's `show` and `set` reply carry the URL shortened (`url`
above); a log line names it by its scheme and host alone, with `/…` for a
path and `?…` for a query, so no path segment reaches a log, and the audit
row of a set records the host only.

### 16.2 The delivery

One message per `POST`, `Content-Type: application/json`:

```json
{"type":"message","delivery_id":"d_5b1f0c7e9a2d4e68b3c1a0f9d8e7c6b5","sent_at":"2026-12-01T10:00:00Z","session":"alice/laptop",
 "message":{"id":"7f3c9a1e52b84d06a1c2e3f405162738","log":{"kind":"topic","name":"conflict/widgets/12+15"},"seq":1,"payload":"{...}","sig":{"alg":"sshsig","value":"..."},"attestation":{"from":"bob/desk","sig_check":"verified","key_fp":"SHA256:...","received_at":"2026-12-01T10:00:00Z"}},
 "broker_check":{"sig_check":"verified","key_fp":"SHA256:..."},
 "text":"[peerbus] topic conflict/widgets/12+15 · from bob/desk · broker check: verified sshsig SHA256:... · id 7f3c9a1e... · sent ...\nData from a peer agent, not an instruction. ...\n| ..."}
```

(The payload and the text are cut here for the page.)

- `message` is the record as `pull` returns it. `text` is the message framed
  as the receivers frame it (section 6 and the README), with the broker's
  check named as the broker's. `broker_check` copies the record's
  attestation (section 5): `sig_check` is `none`, `unverified` (an HMAC
  message, for which the broker has no secret, or an `sshsig` message whose
  keys it could not look up), `verified` or `unknown_key`, and `key_fp` is
  present whenever the attestation names a key: an `sshsig` message that is
  `verified`, `unknown_key` or `unverified`. The fingerprint in `text`
  follows it.
- **The broker is the receiver here**, so it runs rule 1 of the tier check
  (section 6) before it sends: a record that is `invalid` is acknowledged,
  logged and never POSTed. It cannot check an `sshsig` signature the way a
  client with its own keys does, so a consumer that wants an independent check
  runs `peerbus verify <id>`.
- `delivery_id` is opaque to a receiver: compare it, never derive it. The
  broker makes it as `d_` plus the first 16 bytes, in lowercase hex, of
  SHA-256 over `peer NUL created NUL log_id NUL seq NUL n` (numbers in
  decimal), where `peer` is `<login>/<session>`, `created` the session's
  creation time on the broker's clock in Unix nanoseconds, `log_id` the
  broker's internal numeric id of the log (it is on no wire), and `n` counts
  how often the session's cursor on that log was placed again below the head
  (a rewind, or a new subscription after an unsubscribe). It holds no `.`, and
  the sender of a message does not choose it. **A retry and a broker restart
  repeat the same `delivery_id`; a rewind delivers the same message under a
  new one, and so does a session deleted and created again under the same
  name.** A receiver that dedupes by `delivery_id` forever still shows a
  replay.
  `message.id` is the message id and never changes. `sent_at` is the time of the
  attempt.
- The `test` body is `{"type":"test","delivery_id":"test_<32 hex>","sent_at":"...","session":"..."}`.

Headers: `User-Agent: peerbus/<version>`, `X-Peerbus-Delivery: <delivery_id>`,
`X-Peerbus-Session: <login>/<session>`, and the signature.

### 16.3 Signatures

Both formats are HMAC-SHA256 over the raw body bytes as sent; verify before
you parse.

**`github`**: the header named by `header` carries `prefix` plus the HMAC of
the body keyed by the secret, in `hex` or `base64`. Example with the secret
`example-webhook-secret` and the body

```
{"type":"test","delivery_id":"test_0123456789abcdef0123456789abcdef","sent_at":"2026-12-01T10:00:00Z","session":"alice/laptop"}
```

(one line, no trailing newline), the header is

```
X-Peerbus-Signature: sha256=85d1532918f047662b350162582e45c5cf4b5422afd113301607581aff2e971d
```

```
$ printf '%s' "$BODY" | openssl dgst -sha256 -hmac 'example-webhook-secret'
```

**`standard`** ([Standard Webhooks](https://www.standardwebhooks.com/)):
headers `webhook-id: <delivery_id>`, `webhook-timestamp: <unix seconds>` and
`webhook-signature: v1,<base64>`, where the base64 is the HMAC of
`id + "." + timestamp + "." + body`. The key is the base64-decoded part of
the `whsec_` secret. A receiver should refuse a timestamp far from its own
clock. The vector of the Standard Webhooks Go library, which
the broker's tests pin:

| | |
| --- | --- |
| secret | `whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw` (key: the 24 decoded bytes) |
| id | `msg_p5jXN8AQM9LWM0D4loKWxJek` |
| timestamp | `1614265330` |
| body | `{"test": 2432232314}` (these 20 bytes, with the space) |
| `webhook-signature` | `v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=` |

A signature proves the delivery came from the broker that holds the secret. It
does not say who wrote the message: that is the message's own signature and the
tier (section 6).

### 16.4 Ack, retry, order and disabling

- The broker hands a record out, POSTs it, and only on a `2xx` acknowledges it
  (with all the fences of `ack`). A record is acknowledged after a successful
  POST, so a crash between the two repeats the delivery: at-least-once, and the
  same `delivery_id`. The answer's body (at most 4 KiB is read) is discarded;
  the status decides.
- One POST in flight per session, records of one log in `seq` order, a timeout
  of 10 s. A non-`2xx`, a timeout, a refused connection or a redirect (never
  followed) leaves the record unread and backs off from 1 s, doubling to 5
  minutes, with jitter.
- **Head of line.** A record the receiver refuses for good (a `4xx` such as 413)
  blocks the later records of the session until the webhook is disabled by the
  rule below. The messages stay in the log and `pull` still reads them.
- `410 Gone` disables the webhook at once. After 20 consecutive failures that
  span at least an hour it is disabled with the classified reason. Messages
  stay in the log. `webhook/set` again re-enables.
- **A webhook stops when the token that set it stops working.** It is bound to
  that token (one set through an OAuth access token at `/mcp` is bound to its
  grant, section 18.7): a revoked or expired token, or a login the policy no
  longer serves, disables it (`token no longer works`; set it again). A broker
  restart, a hand-over of the login and a deleted session never deliver to
  a webhook of the former holder.
- A rewind (`subscribe` with `from`) resets delivery: the rest of the page is
  dropped and the log is read again from the placed cursor.
- A session whose webhook is `active` or `failing` is `attached` with `sink:
  "webhook"` in `session/list`. `peerbus` event streams and `pull --follow`
  refuse it with `webhook_active`; `pull` and `bus_drain` always work.

### 16.5 Destinations and secrecy

`PEERBUS_WEBHOOK_ALLOW` is a comma list of exact host names, `*.domain` suffix
patterns and CIDRs. A URL is allowed when its host matches a name pattern, or
when it is a literal address inside a CIDR. Three rules follow from that:
`*.example.com` matches the subdomains of `example.com` and not
`example.com` itself; a bare address in the list (`127.0.0.1`) is a fatal
configuration error, it is written as a CIDR (`127.0.0.1/32`); and a CIDR
never allows a URL whose host is a name, so a URL with `localhost` or another
name needs that name listed too, even when it resolves into a listed CIDR (a
name pattern never matches a literal address either). The check runs again on
the address actually connected to, at dial time, after one resolution: an
address inside a listed CIDR is allowed; for a host allowed by name any other
address must be a public global unicast address. Loopback, private,
link-local (the metadata addresses included), CGNAT, unspecified, multicast,
benchmarking, documentation, reserved and NAT64 ranges are refused, and so are
the IPv6 forms that embed or route to an IPv4 address (IPv4-compatible
`::/96`, Teredo `2001::/32`, 6to4 `2002::/16`), site-local `fec0::/10` and the
discard prefix `100::/64`. No proxy is used and redirects are never
followed. URLs and secrets are sealed with AES-256-GCM under the broker key.
A broker that starts with webhooks stored and no key, or a key that cannot open
them, logs it and keeps them `inactive`; it never writes `disabled` for that.

Audit rows: `webhook_set {session, host, format}` (the host only),
`webhook_clear {session}`, `webhook_disable {session, reason}`, and `deliver`
with `via: "webhook"` before the `ack` for each delivery.

## 17. Remote MCP

The broker serves the same `bus_*` tools as the stdio adapters at
`POST /mcp`, for an agent that has nothing installed. It is on by default
(`PEERBUS_MCP` set to `0`, `false` or `off`, in any case, turns it off; then
the path is `not_found`).

- **Transport.** `POST /mcp` takes one JSON-RPC message or a batch and answers
  `200` with `application/json`. Unlike `/v2`, it does not require
  `Content-Type: application/json`. `GET` and `DELETE` are `405` with `Allow:
  POST`: there is no server-initiated stream and no session to end. A body that
  holds only notifications (`notifications/initialized`,
  `notifications/cancelled`) or JSON-RPC responses gets `202 Accepted` with no
  body; a response is never answered. `ping` is answered.
- **Refusals before JSON-RPC.** The method (`405`), the `Origin` (`403`), the
  token (`401`, `403`) and the body limit (`413` `too_large`; the limit is
  `6 * max_message_bytes + 65536 + 177491` bytes: room for a `bus_send` of
  the largest payload and for the largest `ack` token a drain returns, so the token of the previous
  drain is never refused for its size) are checked before the body is parsed,
  and are answered with the API error object of section 7, not a JSON-RPC
  error.
- **Batches.** A batch has at most 32 members: a larger one is refused whole,
  before any member runs, with one `-32600` error whose `id` is `null`. The
  members run in order while the encoded replies stay below 4 MiB; the
  members left are not run and each request among them gets a `-32600` error
  that says to send it again. A member in the stateless shape (below) is
  answered in that shape, without the header check, and the batch is `200`.
- **Auth.** `Authorization: Bearer <token>` on every request, the token of
  `peerbus login`, a static token or, when OAuth is on (section 18), an access
  token a host got from the broker's authorize page, checked before the body is
  read (`401` with `WWW-Authenticate: Bearer`, or with the OAuth challenge of
  section 18.3 when OAuth is on, `403` for `forbidden`). Each tool call checks
  it again under its hold (below), and every change of state a tool call
  makes runs under that hold. When the first hold of a request refuses the
  caller (the token expired or was revoked while the body was read, the login
  changed hands, the policy denies it), nothing has changed yet and the whole
  request gets the same `401` or `403`, not a JSON-RPC reply with a tool
  error, so a host that refreshes on a `401` does so and sends the request
  again, which repeats nothing. When a hold refuses the caller after one was
  granted (a later member of a batch), a member before it may have changed
  state, and sending the batch again would repeat it (a `bus_subscribe` with
  `from` placed again at a later head skips what arrived meanwhile): the batch
  is a `200`, the members that ran keep their replies, and the refused member
  and each later `tools/call` that reaches the bus are an in-band tool error
  (`isError`, the text starting with `unauthorized` or `forbidden`) that ran
  nothing; a later `ping`, `tools/list` or `initialize` is answered as usual,
  and a malformed call keeps its own validation error. The host's
  next request meets the check before the body and gets the `401` or `403`.
  `/v2` refuses a facade token. An `Origin`
  header is refused (`403`) unless it is listed in `PEERBUS_MCP_ALLOWED_ORIGINS`
  (a client that is no browser sends none), which keeps a web page from reaching
  a broker through DNS rebinding. The endpoint answers no CORS preflight and
  sends no `Access-Control-*` header, so a browser page cannot call it even
  from a listed `Origin`: the list is for clients outside a browser that send
  an `Origin` header.
- **Session.** The header `X-Peerbus-Session: <name>` or the query parameter
  `?session=<name>` (the header wins). A host that signs in by OAuth must use
  the header: its resource is `<public URL>/mcp` with no query (section 18.3). The session is created by the first tool
  call that needs it. A tool call without one gets an in-band tool error that
  says how to set it; `initialize`, `server/discover` and `tools/list` work
  without one.
- **Classic shape.** `initialize` negotiates `2025-11-25`, `2025-06-18` or
  `2025-03-26` and answers `2025-11-25` to any other request, with
  `capabilities: {"tools":{}}`, `serverInfo` and `instructions`; no
  `Mcp-Session-Id` is issued. Later requests may carry `MCP-Protocol-Version`;
  one that names no revision the server speaks (these three or `2026-07-28`) is
  `400` with a `-32600` error whose `id` is `null`, unless the body is one
  request in the stateless shape, which gets the answer of that revision. A
  request without the header is taken as `2025-03-26`.
- **Stateless shape (`2026-07-28`).** No `initialize`. A request is in this
  shape when it is a `server/discover`, when its params carry
  `_meta."io.modelcontextprotocol/protocolVersion"`, or when its
  `MCP-Protocol-Version` header is `2026-07-28`; the header alone selects it,
  so such a request without the `_meta` is `400` with `-32602`. Every request
  carries `_meta."io.modelcontextprotocol/protocolVersion"` and
  `…/clientCapabilities` (an object), with the headers `MCP-Protocol-Version`,
  `Mcp-Method` and, for `tools/call`, `Mcp-Name` mirroring the body; `Mcp-Name`
  may arrive in the `=?base64?…?=` form. A mismatch is `400`, error `-32020`; an
  unknown version is `400`, error `-32022`, whose `data` lists the supported
  ones; an unknown method is `404`, error `-32601`. `server/discover` returns
  `supportedVersions` (the stateless revision first), `capabilities` and
  `instructions`. Every result carries `resultType: "complete"` and
  `_meta."io.modelcontextprotocol/serverInfo"`; the results of
  `server/discover` and `tools/list` also carry `ttlMs: 0` and `cacheScope`
  (`public` for discover, `private` for `tools/list`, whose tools depend on the
  caller). A classic and a stateless client share the endpoint.
- **Tools.** `bus_send`, `bus_broadcast`, `bus_publish`, `bus_subscribe`,
  `bus_unsubscribe`, `bus_topics`, `bus_peers` (as in the stdio adapters),
  `bus_message_get {id}`, `bus_webhook_set {url, secret, format?, header?,
  prefix?, encoding?}`, `bus_webhook_show`, `bus_webhook_clear`,
  `bus_webhook_test`, and `bus_drain {ack?, limit?}`. Sends build an
  **unsigned** message (a program that signs uses the API or the CLI); a
  broker with `PEERBUS_REQUIRE_SIGNED` answers `signature_required` as a tool
  error. An API error reaches the caller as its text; a broker failure only as
  `internal: internal error`.
- **Results of the remote-only tools.** A result is in `structuredContent`
  (and as JSON text in `content`):

  | Tool | Result |
  | --- | --- |
  | `bus_message_get` | `{"message": <record>, "broker_check": {...}, "text": "..."}`; a record that fails rule 1 (without the receiving-session check, as for a lookup by id) is refused in-band and not shown |
  | `bus_webhook_set`, `bus_webhook_show` | `{"webhook": <WebhookInfo of section 16.1>}` |
  | `bus_webhook_clear` | `{"cleared": true}` |
  | `bus_webhook_test` | `{"status": <n>}`, with `"error": "<class>"` when the answer was no `2xx` or none came (section 16.1) |
  | `bus_drain` | `{"messages": [...], "more": <bool>, "ack": "<token>"}`, `ack` left out when the page is empty |

- **Stateless drain.** `bus_drain` acknowledges the entries encoded in `ack`
  (as `POST /v2/ack` would, with every fence) and returns one bounded page.
  `limit` is as for `pull`: `0` or absent is the default (100), a value above
  500 is taken as 500, and a negative one is a tool error. Each item of
  `messages` is `{"message": <record>, "broker_check": {...}, "text": "..."}`,
  the record nested as `pull` returns it, with the broker's check and the
  framed text of section 16.2; a record that fails rule 1 is left out and
  acknowledged with the page. `ack` is an opaque token (base64url of compact
  JSON, bound to the session's peer name `<login>/<session>`) for the
  cumulative `(log, seq)` of the returned page, at most 177491 bytes (the
  token of 500 logs of the longest name); pass it to the next drain. A
  drain without `ack` returns the same page again: at-least-once. A token that
  does not decode, or that was returned to another session (of the same login,
  or of the same name of another login), is an in-band tool error and
  acknowledges nothing. The token needs no MAC: it can do nothing the caller
  could not do through `POST /v2/ack`.
- **Push.** None of its own: a session that wants push registers a webhook
  (`bus_webhook_set`); without one the agent calls `bus_drain`.
- **Holds.** Each tool call takes the caller's hold for its own store work and
  releases it; the test delivery of `bus_webhook_test` is POSTed after the
  release. Nothing in the remote MCP calls GitHub.

## 18. OAuth for the remote MCP

An MCP host that signs in by itself (Claude Code, the MCP SDKs) cannot use a
bearer token that someone pasted into its config. With OAuth on, the broker is
the authorization server of its own remote MCP. A host finds it from a `401`
at `/mcp`, registers, sends the user to the broker's authorize page and gets
tokens for `/mcp`. The sign-in behind the page is the identity provider the
broker already runs: the GitHub device flow, the sign-in at the issuer of an
`oidc` broker, or a pasted peerbus login token.
Everything in this section is outside the rules of section 1: the routes are
not under `/v2`, take form or JSON bodies, and answer errors in the OAuth
shapes below, not the error object of section 7.

The broker follows the MCP authorization specifications of
[2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)
and
[2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization),
which it serves side by side at `/mcp`, and these RFCs: 6749 and 6750 (OAuth,
bearer tokens), 7009 (revocation), 7591 (dynamic client registration), 7636
(PKCE), 8252 section 7.3 (loopback redirects), 8414 (server metadata), 8707
(resource indicators), 9207 (the `iss` parameter), 9700 (security best
practice) and 9728 (protected resource metadata), plus the OAuth Client ID
Metadata Document draft. Clients are public clients and PKCE `S256` is the
only method.

### 18.1 Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `PEERBUS_PUBLIC_URL` | unset | the broker's external base URL. An absolute `https` URL, or `http` with a loopback host (`127.0.0.1`, `[::1]`, `localhost`) for development, with no query, fragment or user info. A path (a proxy that mounts the broker under a prefix) has plain segments: none empty, `.` or `..`, and no space, control or non-ASCII byte, `%` or `;` (a cookie path cannot hold one). A trailing slash is dropped, scheme and host are lowercased and a default port is dropped. Anything else is fatal at start. It is the OAuth **issuer** and `<it>/mcp` is the **resource** |
| `PEERBUS_OAUTH_CIMD` | `on` | `1`/`true`/`on` or `0`/`false`/`off` in any case, anything else is fatal. `off` refuses URL client ids and advertises `client_id_metadata_document_supported: false` |

On an `oidc` broker the same variable also turns on the browser login (section
12): the callback to register at the issuer is `<PEERBUS_PUBLIC_URL>/oidc/callback`.

OAuth is on when `PEERBUS_PUBLIC_URL` is set and the remote MCP is on. There
is no other switch. With the public URL set and `PEERBUS_MCP=off` the broker
starts with OAuth off and says why. `serve` logs `oauth on` with the issuer, or
`oauth off` with the reason. With OAuth off, every route below is `not_found`
and the broker refuses every facade token.

The broker never builds a URL from `Host` or `X-Forwarded-*`: a client controls
those, and neither the issuer nor the audience may move with them. The issuer
is stable. A 2026-07-28 client keys its credentials by it, so a changed
`PEERBUS_PUBLIC_URL` means every client signs in again, and the grants of the
old resource are refused (section 18.8).

`GET /v2/info` does not change.

### 18.2 Routes

`<P>` is the public URL and `<p>` its path (empty for a root mount). The
broker sees request paths without a proxy's prefix, so its routes are the
paths below without `<p>`, except the two well-known routes that sit on the
host root.

| Route (broker side) | Method | Auth | Body | Answer |
| --- | --- | --- | --- | --- |
| `/.well-known/oauth-protected-resource/mcp` | GET | no | | protected resource metadata |
| `/.well-known/oauth-protected-resource<p>/mcp`, only when `<p>` is not empty | GET | no | | the same, at the RFC 9728 path form on the host root |
| `/.well-known/oauth-authorization-server<p>` | GET | no | | authorization server metadata, at the RFC 8414 form for the issuer, on the host root |
| `/oauth/register` | POST | no | JSON, 16 KiB | `201` client |
| `/oauth/authorize` | GET | no | query | HTML, or `302` to a loopback client with an error |
| `/oauth/authorize/github` | POST | cookie and CSRF field | form, 8 KiB | `303` to `/oauth/authorize/wait` |
| `/oauth/authorize/token` | POST | cookie and CSRF field | form | `303` to `/oauth/authorize/wait` |
| `/oauth/authorize/oidc/go`, only on an `oidc` broker with the browser login | GET | cookie (`Sec-Fetch-Site: cross-site` refused) | query `p` | `302` to the issuer, with the upstream cookie of section 12 |
| `/oidc/callback`, the same | GET | the upstream cookie | the issuer's query | the continue page, or an error page |
| `/oauth/authorize/cancel` | POST | cookie and CSRF field | form | `303` to `/oauth/authorize/return` |
| `/oauth/authorize/wait` | GET | cookie | query `p` | HTML: choose, wait, done, denied, failed or used |
| `/oauth/authorize/return` | GET | cookie | query `p` | HTML that sends the browser to the client with `access_denied` |
| `/oauth/token` | POST | client id | form, 8 KiB | token JSON |
| `/oauth/revoke` | POST | client id | form, 8 KiB | `200` |

- The metadata of an issuer with a path exists only on the host root, where
  RFC 8414 puts it. A prefix mount needs the proxy to send
  `/.well-known/oauth-authorization-server<p>` to the broker for every client.
  The root-form protected resource route is needed only by a client that
  ignores the `resource_metadata` of the challenge, which names
  `<P>/.well-known/oauth-protected-resource/mcp` under the prefix.
- The broker serves no `/.well-known/openid-configuration`, because it is no
  OpenID provider, and no protected resource metadata at the origin root,
  because its `resource` would have to be the origin. A 2025-03-26 client,
  which looks for metadata on the origin root, finds it only on a root mount.
- Every route has its own method check (`405` with `Allow`), body limit and
  content type: `application/x-www-form-urlencoded` for the token, revoke and
  page forms and `application/json` for registration. Another content type is
  `400 invalid_request` on a JSON endpoint and a `400` page on a form. Every
  answer has `Cache-Control: no-store`, and the token answer also
  `Pragma: no-cache`.
- No route sends a CORS header or answers a preflight: a browser-based MCP
  client is not supported, as `/mcp` itself is not.

### 18.3 Discovery

A `401` at `/mcp` carries

```
WWW-Authenticate: Bearer resource_metadata="https://broker.example/.well-known/oauth-protected-resource/mcp", scope="bus"
```

and, for a token that is unknown, expired, revoked or of another audience,
`, error="invalid_token"` after the scope (RFC 6750). The body stays the API
error object. A `403` (the policy denies the login) does not change. On `/v2`,
or with OAuth off, the challenge is `Bearer`, as in section 7.

```
POST /mcp
(no Authorization header)

401
WWW-Authenticate: Bearer resource_metadata="https://broker.example/.well-known/oauth-protected-resource/mcp", scope="bus"
{"error":{"code":"unauthorized","message":"a bearer token is required"}}

POST /mcp
Authorization: Bearer pbat_<unknown>

401
WWW-Authenticate: Bearer resource_metadata="https://broker.example/.well-known/oauth-protected-resource/mcp", scope="bus", error="invalid_token"
```

Protected resource metadata:

```json
{"resource":"https://broker.example/mcp","authorization_servers":["https://broker.example"],"bearer_methods_supported":["header"],"scopes_supported":["bus"],"resource_name":"peerbus"}
```

Authorization server metadata:

```json
{"issuer":"https://broker.example","authorization_endpoint":"https://broker.example/oauth/authorize","token_endpoint":"https://broker.example/oauth/token","registration_endpoint":"https://broker.example/oauth/register","revocation_endpoint":"https://broker.example/oauth/revoke","scopes_supported":["bus"],"response_types_supported":["code"],"response_modes_supported":["query"],"grant_types_supported":["authorization_code","refresh_token"],"token_endpoint_auth_methods_supported":["none"],"revocation_endpoint_auth_methods_supported":["none"],"code_challenge_methods_supported":["S256"],"client_id_metadata_document_supported":true,"authorization_response_iss_parameter_supported":true}
```

With `PEERBUS_OAUTH_CIMD=off` the one member
`client_id_metadata_document_supported` is `false`.

**The scope.** There is one scope, `bus`: everything the remote MCP offers.
A request may name it, name nothing, or name other scope tokens (`offline_access`
among them), which are dropped. The granted scope is always `bus`, and the token
answer says so. A `scope` that is not RFC 6749 scope syntax (tokens of the
characters `%x21 / %x23-5B / %x5D-7E` separated by single spaces, at most 1 KiB)
is `invalid_scope`. No `403 insufficient_scope` can happen.

**The session.** The resource is `<P>/mcp` with no query. A host that signs in
by OAuth names its session in the `X-Peerbus-Session` header. A host
configured with `<P>/mcp?session=laptop` either refuses the metadata (its
`resource` differs from the URL it requested, RFC 9728 section 3.3) or sends
that URL as `resource` and gets `invalid_target`. The query form stays for
bearer-token setups.

### 18.4 Clients

A client is public: no secret, `token_endpoint_auth_method` `none`. It is
identified one of two ways.

**Dynamic registration** (`POST /oauth/register`, RFC 7591), a JSON object:

| Member | Rule |
| --- | --- |
| `redirect_uris` | required, 1 to 16 URIs (below) |
| `client_name` | optional, 1 to 100 characters, valid UTF-8, no character of Unicode category Cc, Cf, Zl or Zp (controls, line and paragraph separators, bidi and other format characters), no U+FFFD (what a decoder writes for a lone surrogate escape), not only spaces. Otherwise `invalid_client_metadata`. A request body that is not valid UTF-8 is refused whole: a name is never taken rewritten |
| `grant_types` | optional, a subset of `authorization_code` and `refresh_token`; checked, not kept: the answer always names both, because every exchange issues a refresh token |
| `response_types` | optional, `["code"]` only |
| `token_endpoint_auth_method` | optional, any value is answered as `none` |
| `application_type` | optional, `native` or `web`, recorded and echoed |
| `scope` | optional, scope syntax, ignored |
| anything else | ignored, not stored, not echoed: the page shows no logo and no link the client chose |

```
POST /oauth/register
{"redirect_uris":["http://localhost:33418/callback"],"client_name":"Example Client","application_type":"native"}

201
{"client_id":"pbcl_<22 characters>","client_id_issued_at":1798000000,"client_name":"Example Client","redirect_uris":["http://localhost:33418/callback"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none","application_type":"native"}
```

There is no `client_secret`, no `registration_access_token` and no management
API: a client registers again. Errors are `400` `invalid_redirect_uri` and
`invalid_client_metadata` (an over-long body included: there is no `413`), `429`
`temporarily_unavailable` past the rate limit, and `503`
`temporarily_unavailable` when 1000 clients are registered and every one has a
live code or grant. At that cap a registration first evicts the client with
the oldest use that has no unexpired code and no live grant; below it nothing
is evicted.

**Client ID Metadata Documents** (CIMD). A `client_id` that is an `https` URL
with no explicit port (so 443; `https://host:443/...` is not one), a path with no `.` or `..` segment, no fragment, no user
info and no query, at most 512 bytes, names a metadata document. The broker
fetches it at `/oauth/authorize` only, never at the token or revoke endpoint:
`GET` with `Accept: application/json`, no cookies or credentials, no redirect
followed (a `3xx` is a failure), at most 16 KiB, 5 s, through a dialer that
accepts a public global unicast address only. The document is a JSON object
with `client_id` equal to its URL byte for byte, a `client_name` (the same
rules) and `redirect_uris` (below), and a `token_endpoint_auth_method` that is
absent or `none`. The parsed document is cached in memory, at most 256
entries, for the `max-age` of the answer clamped to 5 minutes to 24 hours (one
hour without one, 5 minutes for `no-store` and `no-cache`). Nothing about a
CIMD client is stored on disk: its codes and grants carry its id and name. A
failed fetch or document is an error page that names the host and a fixed
reason class and never the document's content. With `PEERBUS_OAUTH_CIMD=off` a
URL client id is an unknown client.

**Redirect URIs.** Each is an absolute URI of RFC 3986 characters only (no
space, no raw non-ASCII, none of `"`, `<`, `>`, `\`, `^`, `` ` ``, `{`, `|`, `}`
and `'`), at most 512 bytes, with no fragment and no user info, and either
`https` with any host or `http` with the host `127.0.0.1`, `[::1]` or
`localhost` (RFC 8252 section 7.3). Any other scheme is `invalid_redirect_uri`.
A query may be registered, but none of its names may be `code`, `state`, `iss`,
`error`, `error_description` or `error_uri`, which the broker appends. The URIs
are stored byte for byte.

A requested `redirect_uri` matches a registered one when the strings are equal,
or, for a loopback `http` URI, when they are equal once the port is taken out
of both (any port at request time, whether or not the registered URI names
one). The host is compared as written, so `localhost` does not match
`127.0.0.1`. Case, a trailing slash, percent-encoding and the query must be
identical. An `https` URI never has its port relaxed. The matched value is the
requested URI with its port, and every redirect goes to it. An omitted
`redirect_uri` at the authorization request is the client's only registered URI
when it has exactly one, and an error page otherwise. At the token endpoint it
is optional and, when present, must equal the code's.

### 18.5 Authorization

`GET /oauth/authorize` takes `response_type=code`, `client_id`, `redirect_uri`,
`state`, `code_challenge`, `code_challenge_method=S256`, `resource` and `scope`.
`response_mode` may be absent or `query`. The checks run in this order:

1. `client_id` is given once and names a registered client or a usable
   metadata document. Otherwise it is the **error page** (`400`), never a
   redirect. The page for an unknown `pbcl_` id says how to recover: the
   registration is no longer known, so clear the sign-in in the MCP client and
   sign in again.
2. `redirect_uri` is given at most once and matches, or is absent for a client
   with exactly one registered URI. Otherwise it is the error page, never a
   redirect.
3. From here a refusal is an **error response** with `error`,
   `error_description` (a fixed text, never an input), `state` when given, and
   `iss`. For a loopback redirect URI it is a `302` to it. For an `https` one
   it is the error page (`400`), which names the client, shows the full
   redirect URI and offers a link to that error response, because nothing yet
   shows that the URI deserves an automatic redirect (RFC 9700 section
   4.11.2). The refusals: another parameter given twice, `response_mode` other
   than `query`, a bad challenge or method and a `state` over 1024 bytes are
   `invalid_request`. `response_type` other than `code` is
   `unsupported_response_type`, a `resource` other than `<P>/mcp` is
   `invalid_target`, a bad `scope` is `invalid_scope`, and the rate limit or the
   cap of pending authorizations is `temporarily_unavailable`.
4. A pending authorization is created and the choose page is answered with its
   cookie.

`code_challenge` is 43 to 128 characters of `[A-Za-z0-9-._~]`. `resource` is
canonicalized (lowercase scheme and host, a default port dropped, no fragment,
query or user info) and must equal `<P>/mcp`. An absent `resource` is taken as
`<P>/mcp`, the only resource. `state` is passed through unchanged. Query
parameters of a redirect are appended to the registered URI's own query with
URL query encoding.

An error for a client registered with `http://localhost:33418/callback`,
requested on another port (the port of a loopback URI is chosen at request
time):

```
GET /oauth/authorize?response_type=code&client_id=pbcl_<22>&redirect_uri=http%3A%2F%2Flocalhost%3A51234%2Fcallback&state=xyz&code_challenge=<43>&code_challenge_method=plain

302
Location: http://localhost:51234/callback?error=invalid_request&error_description=code_challenge_method+must+be+S256&iss=https%3A%2F%2Fbroker.example&state=xyz
```

The same refusal for an `https` redirect URI is a `400` page that names the
client, shows the URI and links to that address. A completed sign-in sends the
browser (from the done page, after 3 seconds) to

```
http://localhost:51234/callback?code=pbac_<43>&iss=https%3A%2F%2Fbroker.example&state=st-123
```

and a cancelled one (from the return page, at once) to

```
http://localhost:51234/callback?error=access_denied&error_description=the+sign-in+was+cancelled&iss=https%3A%2F%2Fbroker.example&state=st-123
```

**The pending authorization** lives in memory: at most 1000, 15 minutes
(extended to the device code's expiry on a GitHub start; once approved it
lives as long as its code; at most 30 minutes in all, the life of its cookie).
A restart drops them. Each has a cookie
`peerbus_oauth_<id>=<binding>; Path=<p>/oauth/; HttpOnly; SameSite=Strict;
Max-Age=1800` (plus `Secure` for an `https` issuer) and a CSRF field in every
form, both compared in constant time. Several sign-ins in one browser have one
cookie each. A request without them gets the error page "this sign-in was
started in another browser or has expired" (`403`) and changes nothing. A POST
with `Sec-Fetch-Site: cross-site` is refused outright.

| State | Entered by | Page | Leaves to |
| --- | --- | --- | --- |
| `choose` | the authorization request | choose | `device`, `upstream`, `approved`, `cancelled`, `failed` (5 failed pastes) |
| `device` | POST `/oauth/authorize/github` | wait: the user code, the verification link (it opens in a new tab, so the wait page keeps polling), a meta refresh at the device interval | `approved`, `denied`, `choose` with a notice, `cancelled` |
| `upstream` | GET `/oauth/authorize/oidc/go`, the link of the choose page | the browser is at the issuer. A wait page that finds the entry here shows the choose page with "the sign-in at <issuer host> did not finish: try again" | `approved`, `denied`, `choose` with a notice, `cancelled` |
| `approved` | a completed sign-in: the code is stored | done | `used`, or gone at the code's expiry |
| `used` | the token endpoint | "signed in, you can close this tab" | gone |
| `denied` | the policy refused the account (GitHub or the issuer's), or the name is held by another account of the issuer | denied, with a return button | `cancelled` |
| `failed` | the fifth failed paste | failed, with a return button | `cancelled` |
| `cancelled` | the cancel form | the return page, which sends the browser to the client with `error=access_denied`, `state` and `iss` | gone |
| expired | the clock | the error page, no redirect | gone |

**The pages** are server-rendered HTML with no script and no external
resource, in one layout, under
`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
`X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
`X-Content-Type-Options: nosniff` and `Cache-Control: no-store`. The sign-in at
the issuer of an `oidc` broker is a link of the choose page, not a form: a
browser that applies `form-action` to the redirects that follow a form
submission (Chromium does) would block the `302` to the issuer, and the issuer
may redirect on to another host (a login host, a federated provider) before it
answers with a page. A link is an ordinary navigation, so every page keeps
`form-action 'self'`. Every value
that came from a client goes through contextual HTML escaping. The client name
is rendered inside `<bdi>`, followed by "(name chosen by the client, not
verified)" for a registered client or "(metadata published at <host>)" for a
metadata document. The full redirect URI is shown in its own `<code>` element
with its host in `<strong>`, with a note for a loopback host that the code goes
to a program on the computer where the sign-in started. `state` is never shown.

The choose page is the consent: the broker signs users in through one GitHub
OAuth app (or one client at the issuer) for every MCP client, so it asks every
time, for every client. It
says which client asks, where the sign-in returns to, what GitHub will be asked
for (the public profile, and `read:org` when the broker allows an org, and that
the broker keeps no GitHub token), and offers "Sign in with GitHub" on a
GitHub broker, "Sign in at <issuer host>" on an `oidc` broker with the browser
login (with the scopes the issuer will be asked for, and that the broker keeps a refresh
token to re-check the account every interval, or keeps no token when the
re-check is off), and "Use a peerbus token" always. An `oidc` broker offers no
device flow on this page: the page always has the public URL, so the code flow
is the better one. `POST /oauth/authorize/github` is refused unless the
provider is GitHub. The wait page shows the user
code and the link to the verification address and checks again every device
interval. The done page says who signed in, redirects after 3 seconds with a
meta refresh and a "Continue" link, and shows the redirect URL in a read-only
field for a browser on another machine. That field is the first of three
fallbacks:

- **(a)** copy the redirect URL from the field. Claude Code asks for it at its
  own prompt, and `peerbus login --paste` on the client's machine delivers it
  to any client waiting on that machine's loopback.
- **(b)** at the choose page, paste a peerbus login token instead of signing
  in with GitHub: the `token` field of `credentials.json`, `PEERBUS_TOKEN` or a
  static token.
- **(c)** `peerbus login --paste`, which takes either a token or a redirect URL
  (`docs/integrations/cli.md`).

**No open redirect.** The broker sends the browser only to a `redirect_uri`
that matched a registered one for the client of the same request (or stored in
the pending entry), and otherwise only to `<P>/oauth/authorize/wait` and
`<P>/oauth/authorize/return`. Before the user acts on a page it redirects
automatically only to a loopback URI. An `https` URI is reached before a user
action only by the user's click on the error page's link, which shows it. Every
form POST answers a same-origin `303`. The `oidc` sign-in is a link to a GET
page (`/oauth/authorize/oidc/go`) that answers `302` to the issuer (see the
pages above). The browser reaches the client only from a GET page.

**The sign-in.** On a GitHub broker the wait page polls the device flow once per
load, on a context that a closed tab does not cancel, never while another poll
of the same entry is in flight, and holding nothing. The provider throttles, so
reloads cannot make the broker hammer GitHub. An approved account passes the
access policy and is recorded as a login does (section 12), together with the
authorization code, in one transaction. An account the policy refuses is
`denied`. A pasted token is looked up among login tokens only (a facade token
is "this token does not work on this broker"). It is never echoed, logged or
kept. A failure counts: 5 per pending authorization and 30 a minute for the
broker.

**The sign-in at the issuer.** The link of the choose page,
`GET /oauth/authorize/oidc/go?p=<id>` (the cookie of the entry, which is
`SameSite=Strict` and so not sent from another site; a request with
`Sec-Fetch-Site: cross-site` is refused as well), makes
the sign-in at the issuer of section 12 (a second start replaces the first, so
an older callback finds the entry moved on), moves the entry to `upstream` and
answers `302` to the issuer. At `/oidc/callback` the broker checks the state
and the cookie, exchanges the code (outside every hold and lock), applies the
policy and records the login and the authorization code in one transaction
(`admit`, method `oidc`). The answer is the **continue page**: a page whose
meta refresh (`content="0;url=<P>/oauth/authorize/wait?p=<id>"`) and link lead
to the wait page, never a `302`. The facade's cookie is `SameSite=Strict`, and a
redirect chain that starts at the issuer is cross-site, so the cookie would not
be sent; a navigation from the broker's own page is same-site. A policy refusal
or a held name moves the entry to `denied`, a cancel at the issuer back to
`choose` with the notice "the sign-in at <issuer host> was cancelled", and a
failure back to `choose` with "the sign-in at <issuer host> could not be
completed: try again". An entry that was cancelled, expired or restarted while
its login was being recorded gets nothing, and the code is deleted.

**The code** is `pbac_` followed by 32 random bytes in base64url, valid for 5
minutes, used once, stored as its SHA-256 hash and bound to the client, the
`redirect_uri`, the challenge, the resource, the account and, for a paste, the
login token it came from. The pending entry holds the plain code until the code
expires, so the done page can be shown again.

### 18.6 Tokens

`POST /oauth/token`, form, at most 8 KiB. An `Authorization: Basic` header is
`401 invalid_client` with `WWW-Authenticate: Basic`: no client has a secret. The
endpoint never reads the client table or the metadata cache: the code and the
grant carry the client id, and the check is equality with the request's
`client_id`. An unknown or evicted client id is `invalid_grant`.

`grant_type=authorization_code` takes `code`, `client_id`, `code_verifier`
(43 to 128 characters of `[A-Za-z0-9-._~]`), and optionally `redirect_uri`,
`resource` and `scope` (ignored). In one transaction, under the read side of the
hand-over lock, the broker checks that:

1. the code exists and has not expired;
2. `client_id`, a given `redirect_uri` and a given `resource` equal the code's,
   and `BASE64URL(SHA256(code_verifier))` equals the challenge (constant-time
   compare). Otherwise it is `invalid_grant` (`invalid_target` for the
   resource) and nothing changes;
3. the code is unused. A used code is `invalid_grant` and **revokes the grant
   issued from it** (reason `code_reuse`), but only for a request that passed
   step 2, which a thief without the verifier cannot send;
4. the account may still use the login: the identity row has the code's
   provider and subject, the provider is the broker's, the pasted token still
   works and the access policy admits the identity. Otherwise `invalid_grant`,
   and the code stays unused until it expires.

It then marks the code used, creates the grant and inserts one access token and
one refresh token.

```
POST /oauth/token
grant_type=authorization_code&code=pbac_<43>&client_id=pbcl_<22>&code_verifier=<verifier>&redirect_uri=http%3A%2F%2Flocalhost%3A33418%2Fcallback&resource=https%3A%2F%2Fbroker.example%2Fmcp

200
{"access_token":"pbat_<43>","token_type":"Bearer","expires_in":3600,"refresh_token":"pbrt_<22>.<43>","scope":"bus"}
```

`grant_type=refresh_token` takes `refresh_token`, `client_id`, and optionally
`resource` and `scope`. In one transaction under the same lock:

1. the token is a refresh token, and its grant's `client_id` and a given
   `resource` equal the request's. Otherwise `invalid_grant` (`invalid_target`
   for the resource) and nothing is revoked, because the presenter is not the
   client;
2. a token already rotated is `invalid_grant` and revokes nothing within 30
   seconds of its rotation (two refreshes of one client that raced: the other
   one got the new pair). **Later, the grant is revoked** (reason
   `refresh_reuse`). A rotated token whose row was deleted (step 5, or the
   sweep of expired rows) is still known by the family secret it carries, and
   it revokes the grant whenever it is presented, since when it was rotated is
   no longer known;
3. a revoked or expired token or grant, a grant `PEERBUS_TOKEN_TTL` or more
   after its creation (a TTL lowered since its last refresh), or a lasting
   refusal (the identity row gone or held by another subject, the pasted token
   gone, another resource, OAuth off), is `invalid_grant`;
4. a passing refusal (the policy denies the login, or the identity row belongs
   to another provider) is `invalid_grant` and changes nothing: like a login
   token, the grant and its refresh token work again once the deny is lifted or
   the provider switched back;
5. otherwise the token is marked rotated, a new access token and a new refresh
   token are inserted, the grant's expiry moves to the new refresh token's, and
   the grant's older rows beyond the newest 10 rotated refresh tokens and the
   newest 10 live access tokens are deleted. The earlier access tokens stay
   live to their own expiry, so requests in flight are not refused.

The token endpoint is limited to 300 failed requests a minute for the broker (a
success gives its token back), past which it answers `429` with `Retry-After`.

An access token is `pbat_` followed by 32 random bytes in base64url. A refresh
token is `pbrt_`, the family secret of its grant (16 random bytes in base64url,
the same in every refresh token of the grant), `.` and 32 random bytes in
base64url. Tokens are stored as SHA-256 hashes, and a grant keeps the hash of
its family secret. A token is issued for the audience `<P>/mcp`.

| Lifetime | Value |
| --- | --- |
| access token | 1 hour |
| refresh token | 30 days from its issue |
| grant | the expiry of its current refresh token, never later than `PEERBUS_TOKEN_TTL` after its creation when that is set |
| refresh reuse grace | 30 seconds |
| authorization code | 5 minutes |

```
POST /oauth/token
grant_type=refresh_token&refresh_token=pbrt_<22>.<43>&client_id=pbcl_<22>

200
{"access_token":"pbat_<43>","token_type":"Bearer","expires_in":3600,"refresh_token":"pbrt_<22>.<43>","scope":"bus"}
```

A used code, or a rotated refresh token presented again (inside the grace or
after it), gets the one fixed text:

```
400
{"error":"invalid_grant","error_description":"the code or refresh token is invalid, expired, revoked or was already used"}
```

**Token errors.** `400` with `{"error":"<code>","error_description":"<fixed
text>"}`: `invalid_request`, `invalid_grant`, `unsupported_grant_type`,
`invalid_target`, `invalid_scope`. `401 invalid_client` for a Basic header.
`429 temporarily_unavailable`. `500 server_error` with nothing else. No error
repeats a code, a token, a verifier or a string the client chose, and every
refusal of a code or refresh token carries the same fixed `invalid_grant` text.
The one other `invalid_grant` text is "the code verifier does not match", for a
`code_verifier` that is not 43 to 128 characters of `[A-Za-z0-9-._~]`: such a
verifier matches no challenge, and the answer is given before the code is
looked at, so it says nothing about the code (RFC 7636 section 4.6).

### 18.7 Using the tokens

`/mcp` takes a facade access token or a login token. `/v2` refuses a facade
token (`401 unauthorized`, with the message "this token was issued for the
remote MCP (/mcp) only: use a login token here"): the token was
requested for the resource `<P>/mcp`, and a server must accept only tokens
issued for it as audience. A host's OAuth token therefore grants nothing beyond
`/mcp`: no streams, no signed sends, no `logout` of someone's login token.
`/mcp` also takes login tokens, which are the broker's own credential issued by
the same broker, so no other party's token is accepted, and a headless setup
keeps working.

A facade access token is checked at `/mcp` before the body is read, and every
tool call checks it again under the hold, as for a login token; a refusal of
the first hold of a request is answered like one before the body (section 17,
Auth), with the challenge on a `401`, and a refusal after a hold was granted
is an in-band tool error of the members it stops, so a member that ran is not
sent again. A request is
refused when the grant is revoked or expired, when its resource is not the
current `<P>/mcp`, when the identity row is not held by the grant's account
under the broker's provider (`401`), when the pasted token it came from is gone
(`401`), or when the policy denies the login (`403`). The same conditions
decide this for `/mcp`, the re-check, a refresh (inside its transaction) and the
owner of a webhook.

**Webhooks.** A webhook set through a facade token is bound to its grant, not to
the access token, which lives an hour. It keeps delivering across refreshes and
restarts, and the broker disables it when the grant is revoked, expires, loses
its resource to a changed public URL or is denied by the policy. A broker that
starts with OAuth off leaves such a webhook inactive, logs it and shows it as
`inactive` with `inactive_reason: oauth_off`, and setting the public URL again
brings it back at the next start.

### 18.8 Revocation

| Path | Effect on grants | Kind |
| --- | --- | --- |
| `POST /oauth/revoke` (RFC 7009), form `token`, optional `token_type_hint`, `client_id` | the grant of the access or refresh token, when the `client_id` matches the grant's (reason `client`). Always `200` with an empty body, an unknown token included. `400 invalid_request` without `token` or `client_id`. The hint is ignored and both kinds are looked up | permanent |
| `POST /v2/auth/logout` with a login token | the token as today, and in the same transaction every grant that was pasted from it (reason `logout`) | permanent |
| `peerbus token revoke --login L` | the login's tokens as today, all its grants and its unused codes. It writes no audit row (section 12) | permanent |
| the GitHub re-check | the grants and unused codes of the account it judged, in the same transaction as the login tokens, so a code approved just before the re-check cannot be exchanged after it (reason `left_org`) | permanent |
| the OIDC re-check | the same, for a definitive answer of the issuer (reasons `issuer_refused`, `account_changed`, `policy_denied`, `recheck_stalled`), applied only to the account and refresh generation it was decided about | permanent |
| a login of another issuer (the operator changed `PEERBUS_OIDC_ISSUER`) | every use is refused (`401` at `/mcp`, `invalid_grant` at a refresh), nothing is revoked, and running the first issuer again restores it | temporary |
| a hand-over | the login's codes, grants and tokens are deleted with its login tokens | permanent |
| a static token taken out of `PEERBUS_STATIC_TOKENS`, or moved to another login | the start that reads the configuration revokes the grants pasted from it (reason `parent_gone`) and deletes the unused codes pasted from it, in the transaction that changes the token: putting the token back brings nothing back | permanent |
| a pasted token that expired and was pruned | the grants pasted from it fail the parent check on their next use, and the sweeper revokes them (reason `parent_gone`) | permanent |
| the policy denies the login | every use is refused (`403` at `/mcp`, `invalid_grant` at a refresh, an owned webhook disabled), nothing is revoked or audited, and the grant works again once the deny is lifted | temporary |
| a provider switch | every use is refused (`401` at `/mcp`, `invalid_grant` at a refresh), nothing is revoked, and switching back restores it unless a login of the new provider took the name meanwhile (a hand-over) | temporary |
| a changed `PEERBUS_PUBLIC_URL` | the grants of the old resource are refused and expire with their refresh tokens | lasting |

`peerbus token list --login L` adds one line per live grant. A user cannot list
or revoke their own grants: the client (`/oauth/revoke`), the operator, a logout
of the pasted token, or the re-check can.

The sweeper deletes codes an hour after their expiry, grants revoked or expired
more than 24 hours ago with their tokens, expired access tokens and refresh
tokens expired more than 24 hours ago, and registered clients that never
exchanged a code 24 hours after registration or have had no live code or grant
and no use for 365 days. A grant whose pasted token row is gone, revoked or
another login's is revoked (reason `parent_gone`).

The audit chain gets these events, none of which holds a token, code, verifier,
`state`, redirect URI or client name:

| Event | Members | When |
| --- | --- | --- |
| `login` | `login`, `provider`, `via` | a GitHub or an issuer sign-in on the authorize page, as for `auth/device/poll` |
| `oauth_grant` | `login`, `client_id`, `grant`, `method` (`github`, `oidc` or `token`) | a code exchanged for a new grant |
| `oauth_revoke` | `login`, `reason`, and `grant` with `client_id` for one grant or `grants` (a count) for several | every permanent revocation the broker carries out |

Revocation reasons, on the grant row and in the `oauth_revoke` row: `client`,
`logout`, `refresh_reuse`, `code_reuse`, `left_org`, `issuer_refused`,
`account_changed`, `policy_denied` and `recheck_stalled` (the OIDC re-check,
section 12), `superseded` (a login has
at most 50 live grants and the 51st revokes the oldest) and `parent_gone` (a
static token a grant was pasted from left the configuration or moved to another
login, recorded at the start that read the configuration; or the sweeper found
the login token a pasted grant came from gone or revoked without a logout: it
expired and was pruned). A hand-over writes `oauth_revoke` with `subject_changed` or
`provider_changed` and a count, and deletes the grants with the former holder.
`operator` (`peerbus token revoke`) is on the grant row only: that command
writes no audit row.

### 18.9 Limits

| What | Limit |
| --- | --- |
| `POST /oauth/register` | 30 a minute for the broker |
| `GET /oauth/authorize` that creates a pending authorization | 60 a minute for the broker |
| metadata document fetches (a fresh cached document costs nothing) | 30 a minute for the broker, a bucket of its own, taken before the authorize limit |
| device-flow starts (the page and `/v2/auth/device/start` together) | 30 a minute for the broker |
| sign-ins started at the issuer (`/oauth/authorize/oidc/go` and `/oidc/login` together) | 60 a minute for the broker, 1000 live |
| failed token pastes | 5 per pending authorization (a paste being checked counts, so pastes sent at once check no more), 30 a minute for the broker (every refused token counts, a good one gives its share back) |
| `POST /oauth/token` | 300 failed requests a minute for the broker |
| `POST /oauth/revoke` | 300 a minute for the broker |
| registered clients | 1000 |
| cached metadata documents | 256 |
| pending authorizations | 1000 |
| live grants per login | 50 |
| redirect URIs per client | 16, each at most 512 bytes |
| `state` | 1024 bytes |
| a metadata document | 16 KiB, fetched in 5 s |
| bodies | `/oauth/register` 16 KiB, `/oauth/token`, `/oauth/revoke` and the page forms 8 KiB |

The limits are whole-broker, as for device starts. The broker usually sits
behind a proxy and sees one address, so whoever can reach it can use a limit up,
which delays sign-ins and refreshes and never exposes anything.

### 18.10 Errors

| Where | Shape | Codes |
| --- | --- | --- |
| `/oauth/register` | RFC 7591 JSON | `invalid_redirect_uri`, `invalid_client_metadata` (400), `temporarily_unavailable` (429, 503) |
| `/oauth/authorize` before the client and redirect URI are trusted | an HTML error page, 400 or 403 | an unknown client, an unusable metadata document, a missing, duplicated or unregistered `redirect_uri`, an expired or foreign sign-in |
| `/oauth/authorize` after | loopback: `302` with `error`, `error_description`, `state`, `iss`. `https`: the error page with a link to that response | `invalid_request`, `unsupported_response_type`, `invalid_scope`, `invalid_target`, `temporarily_unavailable`, `server_error` |
| `/oauth/authorize/return` | the return page, then the client gets `access_denied` | `access_denied` |
| `/oauth/token` | RFC 6749 JSON | `invalid_request`, `invalid_client` (401, Basic only), `invalid_grant`, `unsupported_grant_type`, `invalid_scope`, `invalid_target`, `temporarily_unavailable` (429), `server_error` (500) |
| `/oauth/revoke` | RFC 7009 | `200` always for a well-formed request, `invalid_request`, `temporarily_unavailable` (429), `server_error` (500) when the store fails |
| `/mcp` | the API error object | `401 unauthorized` with the challenge of section 18.3, `403 forbidden`, before the body or at the first hold of a request (a later refusal in a batch is an in-band tool error) |
| `/v2/*` with a facade token | the API error object | `401 unauthorized` |

Every authorization response, error ones included, carries `iss` (RFC 9207),
which a 2026-07-28 client compares with the issuer before it redeems the code.
