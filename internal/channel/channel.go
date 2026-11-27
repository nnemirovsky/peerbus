// Package channel implements the Claude Code "channels" MCP capability
// (`claude/channel`) for the peerbus cc adapter (--adapter=cc).
//
// Every wire shape here mirrors the authoritative schema in
// CHANNELS_SCHEMA.md (Claude Code v2.1.80+, channels-reference); the typed
// mirror is in handshake_notes.go and is round-trip tested.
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
// <login>/<session>` (AnnounceSelf), and on a takeover of its session it
// pushes one notice and stops following (AnnounceReplaced). Both are gated by
// the caller on Initialized(): Claude Code silently drops notifications that
// arrive before the client has sent notifications/initialized
// (CHANNELS_SCHEMA.md §3).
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
	"encoding/json"
	"fmt"
	"io"

	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/mcp"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// OutboundBus is the broker-facing reply surface the bus_* tools delegate
// to: mcp.Bus without Drain. internal/adapter implements it over the shared
// broker client; the channel layer never touches the broker, signatures or
// the seen-id cache itself.
type OutboundBus interface {
	Send(ctx context.Context, to string, body json.RawMessage) error
	Broadcast(ctx context.Context, body json.RawMessage) error
	Publish(ctx context.Context, topic string, body json.RawMessage) error
	Subscribe(ctx context.Context, topic, from string) error
	Unsubscribe(ctx context.Context, topic string) error
	Topics(ctx context.Context, prefix string) ([]wire.TopicInfo, error)
	Peers(ctx context.Context) (self string, peers []wire.PeerInfo, err error)
}

// Server is the cc-adapter MCP server: the internal/mcp JSON-RPC core
// configured as a claude/channel (experimental capability and Notify push
// path), with the bus_* tools delegating to an OutboundBus.
type Server struct {
	mcp *mcp.Server
}

// busAdapter bridges an OutboundBus to mcp.Bus. Drain is never reached: the
// cc adapter is push-driven and builds its server with mcp.WithoutDrain, so
// bus_drain is neither advertised nor callable.
type busAdapter struct{ OutboundBus }

func (busAdapter) Drain(context.Context) ([]mcp.InboundMessage, error) { return nil, nil }

// NewServer builds the cc-adapter MCP server reading framed JSON-RPC from in
// and writing newline-delimited JSON-RPC to w. It advertises the
// claude/channel experimental capability and the standard tools capability
// and serves the bus_* tools (without bus_drain) over ob. Extra options (for
// example mcp.WithInstructions) are applied after the defaults.
func NewServer(ob OutboundBus, in io.Reader, w io.Writer, opts ...mcp.ServerOption) *Server {
	all := append([]mcp.ServerOption{
		mcp.WithServerName("peerbus-cc-adapter"),
		mcp.WithoutDrain(),
		// CHANNELS_SCHEMA.md §1: the experimental["claude/channel"] value is
		// always {} (not claude/channel/permission, see the package doc).
		mcp.WithChannelCapability(),
	}, opts...)
	return &Server{mcp: mcp.NewServer(busAdapter{ob}, in, w, all...)}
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

// AnnounceSelf pushes one system notification telling the session which peer
// name this adapter is connected as. meta.kind is "system" so the consuming
// agent can tell it from a message.
//
// CALLER CONTRACT: this is the unconditional push primitive. The cc adapter
// must gate the call on Initialized(): Claude Code silently drops
// notifications received before the client signals notifications/initialized
// (CHANNELS_SCHEMA.md §3).
func (s *Server) AnnounceSelf(self string) error {
	return s.mcp.Notify(PushMethod, PushParams{
		Content: fmt.Sprintf("\U0001F4E1 connected as %s", self),
		Meta: map[string]string{
			MetaKind: KindSystem,
			MetaSelf: self,
		},
	})
}

// AnnounceReplaced pushes one system notification telling the session that
// another connection took over this adapter's session, so no more messages
// arrive here; the bus tools keep working. The same CALLER CONTRACT as
// AnnounceSelf applies.
func (s *Server) AnnounceReplaced(self string) error {
	return s.mcp.Notify(PushMethod, PushParams{
		Content: fmt.Sprintf("\U000026A0 another connection took over session %s: peerbus no longer delivers messages here; the bus tools still work", self),
		Meta: map[string]string{
			MetaKind:  KindSystem,
			MetaSelf:  self,
			MetaEvent: EventReplaced,
		},
	})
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
