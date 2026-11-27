# Security policy

## Reporting a vulnerability

Report privately through GitHub, not in a public issue:

**[Open a private security advisory](https://github.com/nnemirovsky/peerbus/security/advisories/new)**

The report is visible only to the maintainer ([@nnemirovsky](https://github.com/nnemirovsky)) until an advisory is published, so nothing sensitive is exposed while a fix is prepared. Expect an acknowledgement within a week.

If the form is unavailable, open a normal issue that says only "I would like a private channel for a security report", with no details, and a private advisory will be opened for you.

Never attach real credentials, tokens, personal data or private files to a report. Describe the shape of the problem instead.

## Supported versions

Only the latest release gets security fixes.

## Scope

peerbus moves messages between AI agents that act on what they receive, so who may send and whether a message is genuine both matter. A vulnerability is a way to break the guarantees in the README's security model, for example:

- calling any operation except `info` and the two device-flow calls without a valid token, or with a revoked, expired or denied one
- posting a message whose sender is not the authenticated login (a payload `from` that the broker accepts although it is not the caller's `<login>/<session>`)
- reading another identity's direct inbox, acknowledging or draining another identity's session, or reading a direct message as a party that is neither its sender's owner nor its recipient's owner
- a client or adapter surfacing a message to its agent when its tier is `invalid`, or showing `signed` for a message whose HMAC does not verify, or after any byte of the payload changed in transit, in the database or at the broker
- a signed direct message accepted by a session it was not addressed to
- a message body that forges a `[peerbus]` header line, closes the `<channel>` tag, or puts a control character on a terminal
- a login that changes hands (renamed or re-admitted under another provider) keeping tokens, sessions or queued messages of its former holder
- a GitHub token reaching a client, or being stored or logged by the broker
- the broker starting with no provider, with both, or with a token shorter than 32 characters, or an adapter starting with an HMAC secret shorter than 32 bytes
- the broker reading, needing or storing the end-to-end HMAC secret
- an edited audit chain that `peerbus audit verify` reports as intact
- the broker, the CLI or an adapter writing a token, the HMAC secret or a message body to its log
- a stored token sent to a broker other than the one that issued it

Out of scope:

- anything done by a party that holds the shared HMAC secret. Every peer of the group holds it, so the `signed` tier proves "someone who holds the secret sent this", not which sender. A holder can sign as any sender. Per-sender signatures are planned for a later release.
- a forged `attested` message from a compromised or malicious broker. `attested` means the broker vouches for the sender and nothing more.
- plain HTTP traffic read on the network. The broker has no TLS: put it behind a TLS proxy, or on a private network, when it is reachable beyond one machine. Tokens and bodies are exposed otherwise.
- message bodies being readable by the broker host and in the database. Bodies are signed, not encrypted.
- an operator revocation (`peerbus token revoke`) missing from the audit log. It runs in a second process and the chain has one writer, the broker.
- one user using up the global device-flow start limit (30 per minute) to block logins for a minute, and any other limit that the README lists under known limits. The rate limit is a loop backstop, not a quota.
- any identity reading or posting to any topic. Topics have no access control by design.
- what an agent does with a genuine message it receives, including instructions in the message body. Escalation and trust policy belong to the consuming agent's prompt.
- duplicate deliveries. Delivery is at-least-once by design and clients drop repeated ids.
- anything that needs an attacker who already controls the broker host or a peer's machine
