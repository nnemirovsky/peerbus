package broker

import (
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// surfaced classifies a message for the session self, which is the receiver
// on every surface the broker serves itself (a webhook, the remote MCP), or
// for no session ("") on a lookup by id. It runs rule 1 of trust.Classify and
// nothing else: the broker has no verifiers, so a signed record is "attested"
// here and the broker's own check of the signature stays in the record's
// attestation.
func surfaced(msg wire.Message, self string) trust.Surfaced {
	return trust.Surfaced{Message: msg, Result: trust.Classify(msg, self)}
}

// surfaceOf is surfaced for a stored record.
func surfaceOf(row store.MessageRow, self string) trust.Surfaced {
	return surfaced(record(row), self)
}
