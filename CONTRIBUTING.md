# Contributing to peerbus

Thanks for contributing. peerbus is a small Go project — an agent-agnostic
durable message bus plus thin adapters. Read [`README.md`](README.md) for the
overview and [`CLAUDE.md`](CLAUDE.md) for the architecture map, the exact
build/run commands, and the load-bearing invariants. This file is the
process; it does not duplicate those.

## Prerequisites

- **Go 1.26+** (matches the `go` directive in `go.mod`, which CI reads).
- **No cgo / no C toolchain** — `modernc.org/sqlite` is pure-Go. Do not add
  cgo dependencies.
- `golangci-lint` is optional; `make lint` falls back to `gofmt` + `go vet`.
- `docker` is optional; only needed for `make deploy-validate` to actually
  validate the compose manifest (it skips and succeeds without docker).

## Build and test

Before opening a PR, all of the following must be clean:

```sh
make test             # go test ./... -race -count=1
make e2e              # the real-binary suite (linux, macOS)
gofumpt -l .          # must print nothing
go vet ./...          # must be clean
make lint             # golangci-lint (or gofmt + go vet without it)
make cross            # builds and vets all six release targets
make deploy-validate  # if you touched deploy/
make generate         # go generate ./...; after a change to internal/framing
```

Some files are rendered from `internal/framing` (the rules region of
`skills/peerbus/SKILL.md` and `docs/integrations/agents-snippet.md`). Never
edit them by hand: change `internal/framing`, run `make generate` (or
`go generate ./...`) and commit the result. `TestRenderedFilesAreCurrent`
in the unit suite fails when a rendered file is stale.

`go build ./...` must succeed. CI runs the unit suite on ubuntu, macOS and
windows, a cross-build of every release target, the e2e suite, gofumpt and
golangci-lint; a PR that fails any of these will not merge. Write portable
code: the binary ships for linux, darwin and windows. A test that needs POSIX
file modes or signals skips on windows with `t.Skip` and a reason.

## Commits

Scoped Conventional Commits with a **lowercase** description, matching the
existing history: `feat(scope): ...`, `fix: ...`, `refactor: ...`,
`docs: ...`. One logical change per commit.

## Pull request expectations

- **Every code change ships tests** — both the success path and the error
  paths. Tests are table-driven; every package has tests. See the testing
  conventions in [`CLAUDE.md`](CLAUDE.md) (`internal/brokertest` runs a real
  broker in the test; restore the global mode registry with `unregisterMode`
  + `t.Cleanup` if your test registers a mode). No `time.Sleep` as
  synchronisation.
- **Do not break the load-bearing invariants** documented in
  [`CLAUDE.md`](CLAUDE.md) (signatures over the exact payload string, ack by
  `(log, seq)` and dedupe by id, the broker storing payload bytes verbatim,
  sender binding, single audit writer, migration only through `serve`,
  exact-match version, no broadcast backfill, invalid messages dropped before
  any surface, broker as a managed long-lived service). Changes that touch these need a clear
  rationale and full test coverage.
- **If you change the wire protocol, update
  [`docs/wire-protocol.md`](docs/wire-protocol.md)** in the same PR. That
  spec is meant to let anyone write a conforming adapter in any language from
  the doc alone — keep it authoritative.
- **Writing your own adapter** does not require changing this repo:
  implement the documented HTTP API against
  [`docs/wire-protocol.md`](docs/wire-protocol.md). Adapter integration
  guides live in [`docs/integrations/`](docs/integrations/).

## Releasing

The plugin version, the marketplace `ref` and the release tag are one version.

1. On a branch, set `version` in `.claude-plugin/plugin.json` and the `ref` of
   the `peerbus` entry in `.claude-plugin/marketplace.json` to the same
   release (`ref` is `v` plus the version), run `go generate ./...`, commit
   `chore(release): X.Y.Z` and merge.
2. Tag that commit `vX.Y.Z` right away and push the tag. Until then a new
   install cannot fetch the `ref`, and a user who updates gets a launcher that
   refuses until the release assets exist.
3. The release and Docker workflows run
   `go run ./internal/claudeplugin/gen -check-tag "$GITHUB_REF_NAME"` first: a
   tag that differs from the plugin version, a marketplace `ref` that differs,
   or stale rendered files publish nothing. Run it locally before tagging.
4. Users then run `claude plugin marketplace update peerbus`,
   `claude plugin update peerbus@peerbus` and `/peerbus:peerbus-setup`.

Release tags are never moved. `claude plugin tag` is not used: its
`peerbus--vX.Y.Z` tags do not start the release.

## Developing the plugin

`claude --plugin-dir <checkout>` loads the plugin from a working tree for one
session, under the marketplace name `inline`. Run `make build` first and
launch Claude Code with `PEERBUS_BIN=<checkout>/bin/peerbus` (an absolute
path): the plugin's MCP server starts through the launcher, which looks in
`PEERBUS_INSTALL_DIR`, `~/.local/bin` and its own `PATH` and never in the
gitignored `bin/`, and runs the `0.0.0-dev` binary with a note. The `bin/` is
on the Bash tool's `PATH` only.

## License

peerbus is [MIT](LICENSE) licensed. By contributing you agree your
contributions are licensed under the MIT License.

## Where to look

- [`README.md`](README.md) — what peerbus is, quick start, security model.
- [`CLAUDE.md`](CLAUDE.md) — architecture map, commands, invariants, testing.
- [`docs/wire-protocol.md`](docs/wire-protocol.md) — the full v2 specification.
- [`docs/upgrading-to-v2.md`](docs/upgrading-to-v2.md) — moving from v1.
- [`docs/integrations/`](docs/integrations/) — per-runtime adapter guides.
- [`docs/cc2cc-parity.md`](docs/cc2cc-parity.md) — the cc2cc parity matrix.
