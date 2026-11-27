package main

// `adapter` subcommand. The v1 adapters went with the WebSocket runtime; the
// v2 modes are wired in when they are ported.

import (
	"fmt"
	"io"
)

// adapterRun is a stub until the v2 adapter modes are wired in. It exits 2.
func adapterRun(_ []string, _, stderr io.Writer) int {
	_, _ = fmt.Fprintf(stderr, "peerbus: adapter: %s\n", notInThisBuildStep)
	return 2
}
