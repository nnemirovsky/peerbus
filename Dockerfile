# Multi-stage build for the peerbus binary.
#
# The image bakes in the full `peerbus` multi-command binary; the ENTRYPOINT is
# `peerbus` and CMD defaults to `["serve"]`, so by default the container is the
# long-lived broker service (peerbus v2: HTTP/JSON API and SSE stream). CMD is
# overridable for ops tasks:
#   docker run --rm peerbus:latest --version
#   docker run --rm -v peerbus-data:/data peerbus:latest audit verify \
#                                                            --db /data/peerbus.db
#
# Adapter mode (`adapter --adapter=cc|generic`) and the client commands are
# technically runnable too, but adapters are stdio MCP children of the agent
# runtime (Claude Code spawns the cc adapter per session; a drain-agent spawns
# the generic adapter). Running an adapter as a long-lived container service
# has no agent stdio to attach to and ends up either orphaned or replicated per
# session, the cc2cc failure mode the broker/adapter split designs out. Use the
# release binary, not the container, for adapters and the CLI.
#
# Pure Go: the durable store uses modernc.org/sqlite (no cgo), so the build is
# CGO_ENABLED=0 and the final image is distroless/static (no libc, no shell).
# One static binary, nothing else.

FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
# VERSION is stamped into the binary, as the release binaries have it: it is
# what `peerbus --version` prints, what /v2/info reports as broker_version and
# what `peerbus status` compares a client against. The release workflow passes
# the tag's version; a local build without it reports 0.0.0-dev.
ARG VERSION=0.0.0-dev
# CGO disabled: modernc.org/sqlite is pure Go. -s -w strips the binary.
RUN CGO_ENABLED=0 go build \
    -ldflags "-s -w -X github.com/nnemirovsky/peerbus/internal/version.Version=${VERSION}" \
    -o /out/peerbus ./cmd/peerbus

FROM gcr.io/distroless/static-debian12
LABEL org.opencontainers.image.source="https://github.com/nnemirovsky/peerbus"
LABEL org.opencontainers.image.description="peerbus: agent-agnostic durable message bus with sessions, topics and trust tiers (broker by default; CMD overridable for audit, token and version)"
LABEL org.opencontainers.image.licenses="MIT"
COPY --from=build /out/peerbus /usr/local/bin/peerbus
# Durable SQLite store (logs, cursors, tokens and the blake3 audit chain) lives
# on a mounted volume at /data. PEERBUS_DB should point here (see
# deploy/compose.yml).
VOLUME ["/data"]
# Broker config is read from PEERBUS_* env (see internal/broker/config.go).
# Exactly one identity provider is required:
#   PEERBUS_STATIC_TOKENS     login:token,login:token (each token >= 32 chars)
#   PEERBUS_GITHUB_CLIENT_ID  GitHub OAuth app (device flow enabled), with
#                             PEERBUS_GITHUB_ALLOWED_ORGS and/or
#                             PEERBUS_GITHUB_ALLOWED_USERS
# Other settings: PEERBUS_LISTEN (default 127.0.0.1:47821; set 0.0.0.0:47821 in
# a container so the published port reaches it), PEERBUS_DB (point at /data),
# retention, session lifetime, rate limit and message size (see the README).
# No PEERBUS_HMAC_SECRET: the broker never needs the end-to-end secret.
# The broker speaks plain HTTP: put a TLS proxy in front of it.
# Default HTTP port. Keep in sync with PEERBUS_LISTEN.
EXPOSE 47821
# No HEALTHCHECK: the distroless image ships no shell or probe tooling.
# GET /v2/info is a cheap liveness probe for an external checker. `restart:
# always` plus the broker's exit on a bad configuration (no provider, both
# providers, a short token: exit 2) is the supervision contract.
ENTRYPOINT ["/usr/local/bin/peerbus"]
CMD ["serve"]
