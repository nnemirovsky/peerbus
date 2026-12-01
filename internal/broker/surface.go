package broker

import (
	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/trust"
)

// surfaceOf classifies a stored record for the session self, which is the
// receiver on every surface the broker serves itself (a webhook, the remote
// MCP). It runs rule 1 of trust.Classify and nothing else: the broker has no
// verifiers, so a signed record is "attested" here and the broker's own
// check of the signature stays in the record's attestation.
func surfaceOf(row store.MessageRow, self string) trust.Surfaced {
	msg := record(row)
	return trust.Surfaced{Message: msg, Result: trust.Classify(msg, self)}
}

// brokerItem is what a consumer of a broker surface sees of one record next
// to the record itself: the broker's check, labelled as the broker's word, and
// the framed text.
type brokerItem struct {
	// BrokerCheck is the broker's check: sig_check always, key_fp only when
	// the broker verified a key.
	BrokerCheck map[string]string `json:"broker_check"`
	// Text is the record framed for a reader that cannot verify signatures:
	// the broker header, the notice, and the prefixed body.
	Text string `json:"text"`
}

// brokerItemOf builds the broker-framed item of a record that passed rule 1.
func brokerItemOf(s trust.Surfaced) brokerItem {
	att := s.Message.Attestation
	return brokerItem{
		BrokerCheck: framing.BrokerCheckMeta(att.SigCheck, att.KeyFP),
		Text:        framing.BrokerText(s, att.SigCheck, att.KeyFP),
	}
}
