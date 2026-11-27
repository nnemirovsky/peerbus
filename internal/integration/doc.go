// Package integration holds the cross-surface tests of peerbus: a real broker
// from internal/brokertest over a SQLite file, driven through every client
// surface (the raw API client, the CLI, the cc adapter and the generic
// adapter) by one Driver interface, so a scenario written once runs against
// every surface and every sender and receiver pair. The package has test
// files only.
package integration
