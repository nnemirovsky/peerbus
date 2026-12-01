package broker

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"lukechampine.com/blake3"
)

// outgoing is a message that passed the checks of a send and waits to be
// appended to its log.
type outgoing struct {
	// payload is raw, decoded.
	payload wire.Payload
	// raw is the payload text that is stored and delivered, byte for byte.
	raw []byte
	// sig is the sender's signature over raw, nil for an unsigned message.
	sig *wire.Sig
	// built says that the broker built raw from the message form of the
	// request. Such a payload carries the time of the call, so a retry of it
	// never has the same bytes.
	built bool
}

// payloadError turns a rejection by wire.BuildPayload or wire.ParsePayload
// into the error of the API: "invalid_name" for a malformed or non-canonical
// name, "invalid_payload" for everything else. The message says which member
// is wrong and why.
func payloadError(err error) *wire.Error {
	if errors.Is(err, wire.ErrInvalidName) {
		return invalidName(err)
	}
	return wire.InvalidPayload(withoutSentinel(err, wire.ErrInvalidPayload))
}

// unknownRecipient is the error of a direct message to a peer that has no
// session.
func unknownRecipient(peer string) *wire.Error {
	return wire.UnknownRecipient(fmt.Sprintf("there is no session %q to deliver to", peer))
}

// Send posts one message from the caller's session called req.Session and
// returns where it landed: the id, the log and the seq in that log.
//
// A request carries exactly one of two forms. With req.Payload the client
// built the payload text itself and may have signed it (req.Sig); the broker
// stores that text byte for byte. With req.Message the broker builds the
// payload for the caller, unsigned: it fills in the sender, the time, a fresh
// id when none is given and the default source.
//
// Either way the sender is bound to the caller: a payload whose "from" is
// not the peer name of the caller's session is "sender_mismatch". A topic
// that does not exist is created. A direct message to a peer that has no
// session is "unknown_recipient"; to an existing session it is queued,
// attached or not.
//
// A message id is unique across the broker, and a send is idempotent by it.
// Sending a payload again with the same bytes returns the original reply.
// Sending a message form again with the same id returns the original reply
// when the same peer sent the same kind, to, source and body before. Any
// other reuse of an id is "id_conflict". A repeated send posts nothing,
// writes no audit row and does not count against the rate limit.
//
// Sends are limited per session and log; past the limit the error is
// "rate_limited" with the time to wait.
//
// binding is the answer of prepareSig, which the HTTP layer gets before it
// takes the hold of the caller (a key lookup can take seconds, and must
// never run under it). Send stores its sig_check and key fingerprint. The
// zero binding stands for a request that was not examined: its signature, if
// any, is stored as unverified.
func (s *Service) Send(caller Caller, req wire.SendRequest, binding sigBinding) (wire.SendReply, error) {
	switch {
	case req.Payload != "" && req.Message != nil:
		return wire.SendReply{}, wire.BadRequest("a send takes either payload or message, not both")
	case req.Payload == "" && req.Message == nil:
		return wire.SendReply{}, wire.BadRequest("a send takes one of payload and message")
	case req.Message != nil && req.Sig != nil:
		return wire.SendReply{}, wire.BadRequest(
			"sig signs a payload the client built: a message the broker builds is unsigned")
	}
	key, err := s.session(caller, req.Session)
	if err != nil {
		return wire.SendReply{}, err
	}
	peer := key.Peer()

	var out outgoing
	if req.Message != nil {
		out, err = s.buildPayload(peer, *req.Message)
	} else {
		out, err = s.checkPayload(peer, req.Payload, req.Sig)
	}
	if err != nil {
		return wire.SendReply{}, err
	}

	if err := s.requireSigned(peer, out, binding); err != nil {
		if reply, found, serr := s.sentBefore(peer, out); serr != nil || found {
			return reply, serr
		}
		return wire.SendReply{}, err
	}

	ref := wire.LogRefFor(out.payload)
	if ref.Kind == wire.KindDirect {
		if err := s.checkRecipient(ref.Name); err != nil {
			return wire.SendReply{}, err
		}
	}

	limit := limitKey{peer: peer, log: ref}
	if ok, retryAfter := s.sends.allow(limit); !ok {
		// A retry of a message that is already stored posts nothing, so the
		// limit does not stand in its way.
		if reply, found, err := s.sentBefore(peer, out); err != nil || found {
			return reply, err
		}
		return wire.SendReply{}, wire.RateLimited(fmt.Sprintf(
			"this session posts too fast to this log: the limit is %d messages in %s",
			s.cfg.rateLimit(), s.cfg.RateWindow), ceilSeconds(retryAfter))
	}
	reply, posted, err := s.post(peer, ref, out, binding)
	if !posted {
		s.sends.refund(limit)
	}
	return reply, err
}

// requireSigned is the require-signed switch of the broker: with
// PEERBUS_REQUIRE_SIGNED a post must carry an sshsig signature the broker
// verified. It returns nil when the switch is off or the post qualifies, and
// else the error to refuse it with: "keys_unavailable" (retryable) when the
// key lookup failed, so a sender that retries gets through once GitHub is
// back, and "signature_required" for everything the broker cannot vouch for
// (no signature, the message form, an HMAC, a key that is not the sender's).
// The caller looks for a stored retry of the message before it refuses, so a
// retry of a message the broker accepted gets the original reply however its
// keys fare now.
func (s *Service) requireSigned(peer string, out outgoing, binding sigBinding) error {
	if !s.cfg.RequireSigned {
		return nil
	}
	sshSigned := out.sig != nil && out.sig.Alg == wire.AlgSSHSig
	switch {
	case sshSigned && binding.check == wire.SigCheckVerified:
		return nil
	case sshSigned && binding.check == wire.SigCheckUnverified:
		return wire.KeysUnavailable(fmt.Sprintf(
			"this broker requires signed posts, and the ssh keys of %q could not be looked up now: try again", wire.LoginOf(peer)))
	case sshSigned && binding.check == wire.SigCheckUnknownKey:
		return wire.SignatureRequired("this broker requires signed posts: the signing key is not one of the keys of " +
			fmt.Sprintf("%q", wire.LoginOf(peer)))
	default:
		return wire.SignatureRequired(
			"this broker requires an ssh signature (alg sshsig) from a key of the sender on every post")
	}
}

// buildPayload builds the payload of the message form of a send for the
// peer. The built text has to pass the same checks as a payload a client
// sends, the size limit included.
func (s *Service) buildPayload(peer string, m wire.SendMessage) (outgoing, error) {
	p := wire.Payload{
		ProtocolVersion: wire.ProtocolVersion,
		ID:              m.ID,
		From:            peer,
		To:              m.To,
		Kind:            m.Kind,
		TS:              s.now().UTC().Format(time.RFC3339),
		Source:          m.Source,
		Body:            m.Body,
	}
	if p.ID == "" {
		p.ID = wire.NewMessageID()
	}
	if p.Source == "" {
		p.Source = wire.DefaultSource
	}
	if len(bytes.TrimSpace(p.Body)) == 0 {
		p.Body = json.RawMessage("null")
	}
	raw, err := wire.BuildPayload(p)
	if err != nil {
		return outgoing{}, payloadError(err)
	}
	if err := s.checkSize(raw); err != nil {
		return outgoing{}, err
	}
	return outgoing{payload: p, raw: raw, built: true}, nil
}

// checkPayload checks a payload text the client built: its size, its shape,
// that it names the peer as the sender, and the shape of its signature.
func (s *Service) checkPayload(peer, payload string, sig *wire.Sig) (outgoing, error) {
	raw := []byte(payload)
	if err := s.checkSize(raw); err != nil {
		return outgoing{}, err
	}
	p, err := wire.ParsePayload(raw)
	if err != nil {
		return outgoing{}, payloadError(err)
	}
	if p.From != peer {
		return outgoing{}, wire.SenderMismatch(fmt.Sprintf(
			"the payload is from %q, and this session is %q", p.From, peer))
	}
	if err := checkSig(sig); err != nil {
		return outgoing{}, err
	}
	return outgoing{payload: p, raw: raw, sig: sig}, nil
}

// checkSize refuses a payload over the size limit with "too_large". The
// limit counts the bytes of the payload text, not those of the request.
func (s *Service) checkSize(raw []byte) error {
	if len(raw) > s.cfg.MaxMessageBytes {
		return wire.TooLarge(fmt.Sprintf("the payload is %d bytes, the limit is %d",
			len(raw), s.cfg.MaxMessageBytes))
	}
	return nil
}

// checkSig checks the shape of a signature; nil, no signature, is fine. The
// broker cannot check an HMAC itself, because it never holds the secret: it
// stores the signature for the receivers to verify. An sshsig signature is
// checked by prepareSig; here it is only held to its encoding.
func checkSig(sig *wire.Sig) error {
	if sig == nil {
		return nil
	}
	if sig.Alg != wire.AlgHMAC && sig.Alg != wire.AlgSSHSig {
		return wire.UnsupportedSig(fmt.Sprintf("this broker takes the signature algorithms %q and %q only",
			wire.AlgHMAC, wire.AlgSSHSig))
	}
	if err := wire.ValidSigValue(sig.Alg, sig.Value); err != nil {
		return wire.BadRequest("sig: " + err.Error())
	}
	return nil
}

// checkRecipient refuses a direct message to a peer that has no session
// with "unknown_recipient". The peer name was validated with the payload.
func (s *Service) checkRecipient(peer string) error {
	login, name, err := wire.SplitPeer(peer)
	if err != nil {
		return unknownRecipient(peer)
	}
	_, err = s.store.GetSession(store.SessionKey{Login: login, Name: name})
	if errors.Is(err, store.ErrUnknownSession) {
		return unknownRecipient(peer)
	}
	if err != nil {
		return fmt.Errorf("send: %w", err)
	}
	return nil
}

// post appends the message to its log. posted reports that this call stored
// it: then the audit rows are written and the stream hub wakes the attached
// sessions that read the log. A retry of a stored message returns the
// original reply with posted unset.
func (s *Service) post(peer string, ref wire.LogRef, out outgoing, binding sigBinding) (reply wire.SendReply, posted bool, err error) {
	row := store.MessageRow{
		ID:       out.payload.ID,
		Log:      ref,
		Sender:   peer,
		Payload:  out.raw,
		SigCheck: wire.SigCheckNone,
	}
	if out.sig != nil {
		row.SigAlg, row.SigValue, row.SigCheck = out.sig.Alg, out.sig.Value, wire.SigCheckUnverified
		if binding.check != "" {
			row.SigCheck, row.KeyFP = binding.check, binding.keyFP
		}
	}
	res, err := s.store.Append(row, ref.Kind == wire.KindTopic)
	switch {
	case errors.Is(err, store.ErrUnknownLog):
		// A topic is created and the broadcast log is built in, so the log
		// that is missing is an inbox: the recipient's session was deleted
		// after it was looked up.
		return wire.SendReply{}, false, unknownRecipient(ref.Name)
	case errors.Is(err, store.ErrIDConflict):
		// The id is stored with other bytes. For a built payload that is
		// what a retry looks like, because the time in it has moved.
		if out.built {
			if first, found, err := s.sentBefore(peer, out); err != nil || found {
				return first, false, err
			}
		}
		return wire.SendReply{}, false, wire.IDConflict(fmt.Sprintf(
			"the message id %q is in use by a message with other content", row.ID))
	case err != nil:
		return wire.SendReply{}, false, fmt.Errorf("send: %w", err)
	}
	reply = wire.SendReply{ID: row.ID, Log: ref, Seq: res.Seq}
	if res.Duplicate {
		return reply, false, nil
	}

	if res.TopicCreated {
		s.topicCreated(ref.Name, peer)
	}
	hash := blake3.Sum256(out.raw)
	s.auditEvent(postEvent{
		ID:          row.ID,
		LogKind:     string(ref.Kind),
		LogName:     ref.Name,
		Seq:         res.Seq,
		From:        peer,
		SigAlg:      row.SigAlg,
		SigCheck:    row.SigCheck,
		KeyFP:       row.KeyFP,
		PayloadHash: hex.EncodeToString(hash[:]),
	})
	s.log.Debug("message posted", "id", row.ID, "log_kind", string(ref.Kind), "log_name", ref.Name,
		"seq", res.Seq, "from", peer)
	s.hub.notify(ref, res.LogID)
	return reply, true, nil
}

// sentBefore looks for a stored message with the id of out and reports
// whether out is a retry of it. If so it returns the reply of the first
// send.
func (s *Service) sentBefore(peer string, out outgoing) (reply wire.SendReply, found bool, err error) {
	stored, err := s.store.GetMessage(out.payload.ID)
	if errors.Is(err, store.ErrUnknownMessage) {
		return wire.SendReply{}, false, nil
	}
	if err != nil {
		return wire.SendReply{}, false, fmt.Errorf("send: %w", err)
	}
	if !sameMessage(stored, peer, out) {
		return wire.SendReply{}, false, nil
	}
	return wire.SendReply{ID: stored.ID, Log: stored.Log, Seq: stored.Seq}, true, nil
}

// sameMessage reports whether out, sent by peer, is a retry of the stored
// message. A payload the client built is one when its bytes are the stored
// ones. A payload the broker built is one when the same peer sent the same
// kind, to, source and body before: the time in it differs on every call,
// so its bytes cannot be compared.
func sameMessage(stored store.MessageRow, peer string, out outgoing) bool {
	if stored.Sender != peer {
		return false
	}
	if !sameSig(stored, out.sig) {
		return false
	}
	if !out.built {
		return bytes.Equal(stored.Payload, out.raw)
	}
	p, err := wire.ParsePayload(stored.Payload)
	if err != nil {
		return false
	}
	return p.Kind == out.payload.Kind && p.To == out.payload.To &&
		p.Source == out.payload.Source && sameJSON(p.Body, out.payload.Body)
}

// sameSig reports whether sig is the signature the stored message carries:
// both have none, or both have the same algorithm and value. A retry of a
// payload with another signature is another message.
func sameSig(stored store.MessageRow, sig *wire.Sig) bool {
	if sig == nil {
		return stored.SigAlg == "" && stored.SigValue == ""
	}
	return stored.SigAlg == sig.Alg && stored.SigValue == sig.Value
}

// sameJSON reports whether two JSON texts are equal once the whitespace
// between their tokens is dropped. Members in another order and another
// spelling of the same string are another text.
func sameJSON(a, b []byte) bool {
	var ca, cb bytes.Buffer
	if json.Compact(&ca, a) != nil || json.Compact(&cb, b) != nil {
		return false
	}
	return bytes.Equal(ca.Bytes(), cb.Bytes())
}

// record builds the record of a stored message: what message/get returns,
// and what every way of delivering a message hands out.
func record(row store.MessageRow) wire.Message {
	msg := wire.Message{
		ID:      row.ID,
		Log:     row.Log,
		Seq:     row.Seq,
		Payload: string(row.Payload),
		Attestation: wire.Attestation{
			From:       row.Sender,
			SigCheck:   row.SigCheck,
			KeyFP:      row.KeyFP,
			ReceivedAt: row.Received,
		},
	}
	if row.SigAlg != "" {
		msg.Sig = &wire.Sig{Alg: row.SigAlg, Value: row.SigValue}
	}
	return msg
}

// MessageGet returns the record of the message with the id req.ID.
//
// A message of a topic or of the broadcast log is open to every caller. A
// direct message is open to the login that sent it and to the login it was
// sent to. For anybody else it is "unknown_message", the same error as for
// an id that does not exist, so a caller cannot probe for the direct
// messages of others.
func (s *Service) MessageGet(caller Caller, req wire.MessageGetRequest) (wire.Message, error) {
	if err := wire.ValidateMessageID(req.ID); err != nil {
		return wire.Message{}, invalidName(err)
	}
	row, err := s.store.GetMessage(req.ID)
	if err != nil && !errors.Is(err, store.ErrUnknownMessage) {
		return wire.Message{}, fmt.Errorf("message get: %w", err)
	}
	if err != nil || !mayRead(caller, row) {
		return wire.Message{}, wire.UnknownMessage(fmt.Sprintf("there is no message %q that you may read", req.ID))
	}
	return record(row), nil
}

// mayRead reports whether the caller may read a stored message: any message
// of a topic or of the broadcast log, and a direct message its login sent or
// received.
func mayRead(caller Caller, row store.MessageRow) bool {
	if row.Log.Kind != wire.KindDirect {
		return true
	}
	return wire.LoginOf(row.Sender) == caller.Login || wire.LoginOf(row.Log.Name) == caller.Login
}
