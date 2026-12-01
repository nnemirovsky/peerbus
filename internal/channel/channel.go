// Package channel implements the Claude Code "channels" MCP capability
// (`claude/channel`) for the peerbus cc adapter (--adapter=cc).
//
// Every wire shape here mirrors the authoritative schema in
// CHANNELS_SCHEMA.md (Claude Code v2.1.80+, channels-reference), summarized
// in docs/spikes/claude-channel-handshake.md.
//
// What this is: a stdio MCP server that is, additionally, a claude/channel.
// It advertises capabilities.experimental["claude/channel"]={} (which
// registers Claude Code's notification listener, so a push wakes an idle
// session) and the standard tools={} capability (the bus_* tools). It is
// built on top of internal/mcp, the same JSON-RPC core the generic adapter
// uses, so framing, dispatch and tool plumbing are not reimplemented here.
//
// Inbound (push-wake): a message that the adapter's follower has classified
// (trust.Surfaced, invalid ones already dropped) becomes a
// `notifications/claude/channel` notification whose params are
//
//	{ content: framing.ChannelContent(s), meta: framing.ChannelMeta(s) }
//
// The content is the fixed delivery frame (header, notice, prefixed body)
// with the body escaped, because Claude Code inserts channel content into the
// <channel> tag verbatim. meta keys are identifier-safe (letters, digits and
// underscore) per CHANNELS_SCHEMA.md §3: keys with hyphens are silently
// dropped by Claude Code. Deliver returns the error of the write, so the
// caller acknowledges a message only when its push reached the host.
//
// After each (re)connect the cc adapter announces `connected as
// <login>/<session>; push is on` (AnnounceSelf). When delivery ends it says so with one
// notice: another connection took the session over (AnnounceReplaced), the
// broker refuses the caller (AnnounceStopped), or the session was removed on
// the broker and made again (AnnounceRecreated). All are gated by the caller
// on Initialized(): Claude Code silently drops notifications that arrive
// before the client has sent notifications/initialized (CHANNELS_SCHEMA.md
// §3).
//
// Outbound (reply path): standard MCP tools/list and tools/call exposing the
// bus_* tools, served by the same internal/mcp tool plumbing over the same
// broker client. The reply path is ordinary MCP tool calls; there is no
// special channel reply notification (CHANNELS_SCHEMA.md §4).
//
// Permission relay (notifications/claude/channel/permission) is deliberately
// not implemented: peerbus keeps escalation policy in the consuming agent's
// prompt, never in the bus. We therefore do not declare
// experimental["claude/channel/permission"].
package channel

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"

	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/mcp"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// PushMethod is the JSON-RPC notification method the server emits to
// push-wake an idle session (CHANNELS_SCHEMA.md §3).
const PushMethod = "notifications/claude/channel"

// The meta keys of the adapter's own notices, next to framing.MetaKind. The
// keys of a delivered message are in internal/framing (framing.ChannelMeta).
// Every key is an identifier (letters, digits, underscore): Claude Code
// silently drops any other.
const (
	MetaSelf  = "self"
	MetaEvent = "event"
)

// ServerName is the name the cc adapter gives in the MCP handshake.
const ServerName = "peerbus-cc-adapter"

// KindSystem is the framing.MetaKind of a notice from the adapter itself, as
// opposed to a message (whose kind is direct, topic or broadcast).
const KindSystem = "system"

// The MetaEvent values of the notices that say delivery has ended or was
// interrupted.
const (
	// EventReplaced: another connection took over the session.
	EventReplaced = "replaced"
	// EventStopped: the broker refuses the caller; nothing is delivered any
	// more.
	EventStopped = "stopped"
	// EventRecreated: the session was removed on the broker and the adapter
	// made it again, without its subscriptions.
	EventRecreated = "recreated"
)

// PushParams is the `params` of a `notifications/claude/channel` push
// (CHANNELS_SCHEMA.md §3):
//
//   - Content (required): the event body, delivered as the text content of
//     the injected <channel> XML tag.
//   - Meta (optional): each key/value becomes an XML attribute on the
//     <channel> tag. All values are strings. Keys must be valid identifiers
//     (letters, digits, underscores only); keys with hyphens or special
//     characters are silently dropped by Claude Code.
type PushParams struct {
	Content string            `json:"content"`
	Meta    map[string]string `json:"meta,omitempty"`
}

// Server is the cc-adapter MCP server: the internal/mcp JSON-RPC core
// configured as a claude/channel (experimental capability and Notify push
// path), with the bus_* tools delegating to an mcp.Bus.
type Server struct {
	mcp *mcp.Server
}

// pushOnly is a bus without Drain, whatever the bus it wraps can do: the cc
// adapter pushes, so bus_drain is neither listed nor callable on it.
type pushOnly struct{ mcp.Bus }

// NewServer builds the cc-adapter MCP server reading framed JSON-RPC from in
// and writing newline-delimited JSON-RPC to w. It advertises the
// claude/channel experimental capability and the standard tools capability
// and serves the bus_* tools (without bus_drain) over bus. Extra options (for
// example mcp.WithInstructions) are applied after the defaults.
func NewServer(bus mcp.Bus, in io.Reader, w io.Writer, opts ...mcp.ServerOption) *Server {
	all := append([]mcp.ServerOption{
		mcp.WithServerName(ServerName),
		// CHANNELS_SCHEMA.md §1: the experimental["claude/channel"] value is
		// always {} (not claude/channel/permission, see the package doc).
		mcp.WithChannelCapability(),
	}, opts...)
	return &Server{mcp: mcp.NewServer(pushOnly{bus}, in, w, all...)}
}

// Serve runs the JSON-RPC read/dispatch loop until ctx is cancelled or stdin
// closes (the cc adapter's lifecycle is bound to its stdio session).
func (s *Server) Serve(ctx context.Context) error { return s.mcp.Serve(ctx) }

// Deliver pushes one classified message into the session as a
// notifications/claude/channel notification: the framed, escaped content and
// the meta attributes of framing.ChannelMeta. It returns the error of the
// write; a message counts as consumed only when it is nil.
func (s *Server) Deliver(msg trust.Surfaced) error {
	return s.mcp.Notify(PushMethod, PushParams{
		Content: framing.ChannelContent(msg),
		Meta:    framing.ChannelMeta(msg),
	})
}

// notice pushes one system notification from the adapter itself. meta.kind is
// "system", so the consuming agent can tell it from a message.
//
// CALLER CONTRACT: this is the unconditional push primitive. The cc adapter
// must gate every notice on Initialized(): Claude Code silently drops
// notifications received before the client signals notifications/initialized
// (CHANNELS_SCHEMA.md §3).
func (s *Server) notice(self, event, content string) error {
	meta := map[string]string{framing.MetaKind: KindSystem, MetaSelf: self}
	if event != "" {
		meta[MetaEvent] = event
	}
	return s.mcp.Notify(PushMethod, PushParams{Content: content, Meta: meta})
}

// AnnounceSelf tells the session which peer name this adapter is connected
// as.
func (s *Server) AnnounceSelf(self string) error {
	return s.notice(self, "", fmt.Sprintf("\U0001F4E1 connected as %s; push is on", self))
}

// AnnounceReplaced tells the session that another connection took over this
// adapter's session, so no more messages arrive here; the bus tools keep
// working.
func (s *Server) AnnounceReplaced(self string) error {
	return s.notice(self, EventReplaced, fmt.Sprintf(
		"\U000026A0 another connection took over session %s: peerbus no longer delivers messages here; the bus tools still work", self))
}

// AnnounceStopped tells the session that the broker refuses this adapter
// (the login was revoked, expired or is no longer allowed), so nothing is
// delivered any more and the tools fail too. reason is the broker's answer.
func (s *Server) AnnounceStopped(self, reason string) error {
	return s.notice(self, EventStopped, fmt.Sprintf(
		"\U000026A0 peerbus stopped delivering messages to session %s: %s. Log in again (`peerbus login`) and restart this session to receive messages", self, reason))
}

// AnnounceWebhookActive tells the session that the adapter stopped because
// the session pushes to a webhook. It is an EventStopped notice, like
// AnnounceStopped, with a remedy that fits: clearing the webhook, where a
// refused login needs a new one.
func (s *Server) AnnounceWebhookActive(self string) error {
	return s.notice(self, EventStopped, fmt.Sprintf(
		"\U000026A0 peerbus stopped delivering messages to session %s: %s. Restart this session after clearing it to receive messages here",
		self, wire.WebhookActiveMessage(self)))
}

// AnnounceRecreated tells the session that its session was removed on the
// broker and that the adapter made it again: what it was subscribed to and
// what was unread are gone.
func (s *Server) AnnounceRecreated(self string) error {
	return s.notice(self, EventRecreated, fmt.Sprintf(
		"\U000026A0 session %s was removed on the broker and was created again: its subscriptions and unread messages are gone, subscribe again to the topics you follow", self))
}

// Initialized returns a channel that is closed once the MCP client has sent
// notifications/initialized (the handshake completion signal). The cc
// adapter attaches its stream and announces only after it fires.
func (s *Server) Initialized() <-chan struct{} { return s.mcp.Initialized() }

// nameSuffixAlphabet is the base36 alphabet used for the 3-char random
// suffix in UniqueName. Lowercase to match the rest of the name.
const nameSuffixAlphabet = "0123456789abcdefghijklmnopqrstuvwxyz"

// nameSuffixLen is the length of the random suffix in a generated name.
// 3 chars in base36 = 46656 distinct suffixes per (adjective, noun) pair.
// Combined with ~200 adjectives and ~200 nouns the total keyspace is
// ~1.86 billion combinations, so two adapters minting the same name is
// essentially impossible. The adapter creates the session with create_only
// and rotates the name on session_exists, which is the backstop.
const nameSuffixLen = 3

// UniqueName mints a friendly, lowercase session name in the shape
// "<adjective>-<noun>-<3 base36>" (e.g. "wild-wasp-3kx"), drawing fresh
// entropy from crypto/rand. A name that the user configures is never
// generated here; the caller rotates a minted name on a collision.
func UniqueName() string {
	return fmt.Sprintf("%s-%s-%s", pickWord(nameAdjectives), pickWord(nameNouns), randomSuffix())
}

// pickWord picks one entry uniformly at random from words. The list must
// be non-empty (the curated wordlist.go guarantees this).
func pickWord(words []string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	// 64-bit unbiased index: modulo a non-power-of-two introduces a
	// negligible bias for our list sizes (~200), well below the noise
	// floor of name collisions we already tolerate.
	n := uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
		uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
	return words[n%uint64(len(words))]
}

// randomSuffix returns a nameSuffixLen-char lowercase base36 string drawn
// from crypto/rand.
func randomSuffix() string {
	var b [nameSuffixLen]byte
	_, _ = rand.Read(b[:])
	out := make([]byte, nameSuffixLen)
	for i, v := range b {
		out[i] = nameSuffixAlphabet[int(v)%len(nameSuffixAlphabet)]
	}
	return string(out)
}
