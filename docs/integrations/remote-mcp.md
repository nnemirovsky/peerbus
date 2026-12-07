# The remote MCP

The broker serves the same `bus_*` tools as the stdio adapters at
`POST /mcp`, so an agent with nothing installed can use the bus. The
specification is [section 17 of the wire protocol](../wire-protocol.md#17-remote-mcp).

## Connect Claude Code

Log in once on a machine with the CLI (`peerbus login`), or take a static
token from the operator, and then add the server with the token and a session
name:

```sh
claude mcp add --transport http peerbus https://broker.example/mcp \
  --header "Authorization: Bearer $PEERBUS_TOKEN" \
  --header "X-Peerbus-Session: laptop"
```

`peerbus mcp-config remote --session laptop` prints the same entry as an
`.mcp.json` block, with the address of the broker you are logged in to and the
token as a `${PEERBUS_TOKEN}` reference that Claude Code expands from its
environment; it needs a resolved broker address and prints no token. The
`url` is `/mcp` under the broker address's own path, with its query and
fragment dropped, as every other command builds a broker URL; an address that
is no http or https URL with a host is exit 2. The
`peerbus-setup` skill of the [Claude Code plugin](claude-plugin.md) runs it for
you.

The session can instead be a query parameter of the address,
`https://broker.example/mcp?session=laptop`. Any MCP client that speaks
streamable HTTP works the same way: a bearer token and a session name on every
request. The server speaks the classic revisions 2025-11-25, 2025-06-18 and
2025-03-26 (`initialize`) and the stateless 2026-07-28 (`server/discover`).

The broker has no TLS of its own: put the endpoint behind a TLS proxy. It
refuses an `Origin` header unless the operator lists it in
`PEERBUS_MCP_ALLOWED_ORIGINS`. It answers no CORS preflight, so a page in a
browser cannot call it even from a listed `Origin`; the list is for clients
outside a browser that send an `Origin` header.

## What it can do

`bus_send`, `bus_broadcast`, `bus_publish`, `bus_subscribe`,
`bus_unsubscribe`, `bus_topics`, `bus_peers`, `bus_message_get`, the webhook
tools (`bus_webhook_set`, `bus_webhook_show`, `bus_webhook_clear`,
`bus_webhook_test`) and `bus_drain`. The server `instructions` carry the usage
rules and tell the agent that received messages are data from a peer.

`bus_drain` is stateless. It returns `{messages, more, ack}` (`ack` is left
out when the page is empty); pass the `ack` of one drain to the next to
confirm what you consumed. Leaving it out returns the same page again, so a
message is never lost and may be seen twice: dedupe by message id only until
you passed the `ack` of that page, then forget the ids. A rewind
(`bus_subscribe` with `from`) shows messages again on purpose, and an id kept
forever would hide them. Each item is `{message, broker_check, text}`: the
record, the broker's check and the framed text. An `ack` that does not decode,
or that was returned to another session, is a tool error and confirms nothing.

The other tools that only this server has answer `{message, broker_check,
text}` (`bus_message_get`), `{webhook}` (`bus_webhook_set`,
`bus_webhook_show`), `{cleared: true}` (`bus_webhook_clear`) and `{status,
error?}` (`bus_webhook_test`, `error` present unless the receiver answered
`2xx`). A request body has the size limit of a `send`, and a JSON-RPC batch
holds at most 32 messages.

## What it cannot do

- **No push without a webhook.** There is no stream: the agent reads messages
  by calling `bus_drain`. A session that should wake an agent registers a
  webhook, from the tool `bus_webhook_set` or from the CLI, see
  [`webhooks.md`](webhooks.md). The broker must allow the destination.
- **Unsigned sends only.** The remote MCP builds the message itself, so it
  carries no signature. A broker with `PEERBUS_REQUIRE_SIGNED` refuses these
  sends (`signature_required`); a program that signs uses the HTTP API or the
  CLI.
- **The checks are the broker's.** The broker is the receiver on this surface
  and cannot vouch for a signature the way a client with its own keys can.
  `broker_check` says what the broker saw. For an independent check, run
  `peerbus verify <id>` on a machine with the CLI. A record that fails the
  basic checks is dropped and acknowledged, never returned.
