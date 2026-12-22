// Package webhook holds what the broker needs to push a session's messages to
// an HTTP endpoint: the destination policy and the guarded client, the
// delivery body and its signatures, and the classified errors. The sealing of
// a webhook's URL and secret at rest is package seal.
package webhook
