# The remote MCP

The broker serves the same `bus_*` tools as the stdio adapters at
`POST /mcp`, so an agent with nothing installed can use the bus. The
specification is [section 17 of the wire protocol](../wire-protocol.md#17-remote-mcp),
and the OAuth sign-in for hosts that do it by themselves is
[section 18](../wire-protocol.md#18-oauth-for-the-remote-mcp).

## Sign in with OAuth

A host that signs in by itself needs no token pasted into its config. The
operator turns this on by setting `PEERBUS_PUBLIC_URL` on the broker to its
external address (for example `https://broker.example`, or
`https://broker.example/peerbus` behind a proxy that strips the prefix). It is
the OAuth issuer, and `<it>/mcp` is the resource. The broker never learns its
address from a request header. A broker without it answers a host with a plain
`401`, and the host reports that it cannot sign in: use the token way below.

In Claude Code, add the server with the session as a **header**:

```sh
claude mcp add --transport http peerbus https://broker.example/mcp \
  --header "X-Peerbus-Session: laptop"
```

Then open `/mcp`, choose `peerbus` and Authenticate, or run `claude mcp login
peerbus`. Over SSH or with no browser, `claude mcp login peerbus --no-browser`
prints the address to open elsewhere and asks for the address the browser ended
on (it needs an interactive terminal for that prompt: `ssh -t`).
`peerbus mcp-config remote --session laptop --oauth` prints the same entry as
an `.mcp.json` block, without the `Authorization` header, and says how to sign
in. It never asks the broker whether OAuth is on. Its `url` is this CLI's
broker address with `/mcp`, and it must be the broker's public URL with `/mcp`:
when this CLI reaches the broker by another address (an internal or loopback
one), replace the `url`, or the host refuses the broker's metadata or is
refused with `invalid_target`.

The session must be the header, never `?session=` in the address, with OAuth:
the resource is `<public URL>/mcp` with no query, so a host configured with the
query form either refuses the broker's metadata or is refused as `invalid_target`.

The host finds the broker's endpoints from the `401` of `/mcp`, registers
itself and opens the broker's own sign-in page in a browser. The page shows
which client asks (for a client that registered itself the name is its own
claim and labelled as not verified, for one that publishes a metadata document
the host that publishes it), the full address the sign-in returns to, and what
GitHub (or the issuer) will be asked for. **It asks every time, for every client**, because
the broker signs everyone in through one GitHub OAuth app (or one client at the
issuer): the page is the
consent for that client. Sign in with GitHub (the page shows a code and a link
to github.com, and checks again by itself) or, on an OIDC broker, choose "Sign
in at <issuer host>" (the browser goes to the issuer, and the page says which
scopes it will ask for and that the broker keeps a refresh token to re-check the
account, or no token when the re-check is off), or, on a static broker or with
a token at hand, use a peerbus token. The sign-in at the issuer ends on a page
that sends the browser on to the broker's wait page by itself, then back to the
client. An OIDC broker offers no device flow on this page. The browser then goes back to the client
with a code that the client exchanges for an access token (1 hour) and a
refresh token (30 days, replaced on every refresh). The host does the refresh
by itself.

### The fallbacks

The browser is not always on the machine that runs the host. The page offers
three ways around it:

- **(a) Copy the address.** The final page shows the address the browser would
  go to, in a field. Open it on the host's machine. Claude Code asks for the
  address at its own prompt. For another host, run `peerbus login --paste` on the
  host's machine, paste the address, and it hands it to the host that waits on
  that machine's loopback (`curl '<the address>'` there does the same).
- **(b) Paste a token on the page** instead of signing in with GitHub: the
  `token` field of `credentials.json` in the peerbus config directory, the value
  of `PEERBUS_TOKEN`, or a static token from the operator. No command prints a
  token, so copy it in your own terminal or editor. The grant is then tied to
  that token: logging out of it ends the grant.
- **(c) `peerbus login --paste`** reads one line, a token (stored as
  `--token-stdin` stores it) or an address from (a), see
  [`cli.md`](cli.md#login-and-identity).

### A stale client id

If the broker no longer knows the client the host registered (the database was
replaced, or an unused client was pruned), the sign-in page says "unknown
client" and how to recover: clear the sign-in in the host (in Claude Code,
`claude mcp logout peerbus`, or Clear authentication under `/mcp`) and sign in
again. If the host keeps the registration through that and the page says
"unknown client" again, remove the server from the host and add it again (in
Claude Code, `claude mcp remove peerbus` deletes the stored registration too).

### Signing out

`claude mcp logout peerbus` clears what Claude Code stored, and by its
documentation also revokes the tokens at an authorization server that supports
revocation, which the broker does (`/oauth/revoke`). `claude mcp remove`
deletes the stored tokens without revoking them, so run `logout` first: a grant
that was never revoked stays live until it expires (30 days after its last
refresh) or the operator revokes it.

### Headless, on bearer tokens

`claude -p` and the Agent SDK cannot run the OAuth flow. A headless setup stays
on a bearer token: `peerbus login --start` and `--finish` (or a static token),
then the entry that `peerbus mcp-config remote --session <name>` prints, with
its `Authorization` header. A host with a configured `Authorization` header
that the broker refuses fails to connect and does not fall back to OAuth.
Sign-in from an interactive session (or `claude mcp login`) comes first for
OAuth.

### What a grant can do

A token a host got through OAuth works at `/mcp` and nowhere else: the broker
refuses it on `/v2`, so it grants no streams, no signed sends and no logout of
anybody's login token. A login token still works at `/mcp`. A grant ends when
the client revokes it (`/oauth/revoke`), when the login token it was pasted
from is logged out, when the operator runs `peerbus token revoke --login`, when
the GitHub or the OIDC re-check removes the account and when the login changes hands. While
the access policy denies the login, or the broker runs another provider, the
grant is refused and works again when that is lifted. A user cannot list or
revoke their own grants: `peerbus token list --login` shows them to the
operator. A webhook set through OAuth keeps delivering across refreshes and
restarts, and stops with its grant.

### Behind a proxy

OAuth endpoints are all under the public address, and the broker sees paths
without a prefix. For a root mount nothing special is needed. For a prefix
mount (`PEERBUS_PUBLIC_URL=https://broker.example/peerbus`) the proxy must also
send this path from the host root to the broker, because RFC 8414 puts the
metadata of an issuer with a path there:

```
/.well-known/oauth-authorization-server/peerbus   (required)
/.well-known/oauth-protected-resource/peerbus/mcp (recommended)
```

The second is needed only by a client that ignores the `resource_metadata`
address of the `401` and probes the RFC 9728 path form. Claude Code's
documentation names the well-known path and not the challenge, so forward it
too when Claude Code signs in through a prefix mount. Browser-based MCP clients, which need CORS, are not
supported, because the broker sends no CORS header on any of these routes or
on `/mcp`.

### Outbound requests and `PEERBUS_OAUTH_CIMD`

A client may use a URL as its id and publish a metadata document there. The
broker fetches it when someone opens the authorize address: an outbound request
to a public address chosen by whoever opened it, bounded to 16 KiB and 5
seconds, with no redirect, 30 a minute for the whole broker. It never reaches a
private or loopback address. An operator who allows the broker no outbound
request but GitHub's sets `PEERBUS_OAUTH_CIMD=off`: URL client ids are then
refused, and hosts register themselves instead.

## Connect Claude Code with a token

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
