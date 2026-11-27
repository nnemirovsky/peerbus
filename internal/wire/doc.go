// Package wire defines what peerbus v2 puts on the wire. It holds types and
// validation only: no transport, no storage, no signing.
//
//   - names.go: the character rules for logins, session names, peer names
//     ("<login>/<session>"), topics, message ids and sources.
//   - payload.go: the Payload, the signed content of a message. A sender
//     builds it once as a JSON text (BuildPayload), the broker stores and
//     returns that exact text, and a signature covers its UTF-8 bytes. A
//     receiver reads it with ParsePayload and never re-encodes it.
//   - message.go: the Message record that pull, the event stream and
//     message/get return. It carries the payload as a JSON string, next to
//     the signature and the broker's own attestation.
//   - api.go: the request and reply bodies of the HTTP API under /v2 and the
//     event names of the SSE stream.
//   - errors.go: the Error an operation fails with, one constructor per error
//     code, and the size limits.
//
// The protocol version is "v2" and is matched exactly: there is no
// negotiation.
package wire
