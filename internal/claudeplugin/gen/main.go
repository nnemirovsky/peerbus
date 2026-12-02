// Command gen checks the plugin manifests against a release tag. Plan task 10
// gives it the rendering of the generated files.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/nnemirovsky/peerbus/internal/claudeplugin"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is main with its streams: it returns the exit code, 0 on success, 1 on
// a failed check and 2 on a bad flag.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "repository root")
	tag := fs.String("check-tag", "", "check this release tag against the manifests and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "gen: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if *tag == "" {
		return 0
	}
	if err := claudeplugin.CheckTag(*root, *tag); err != nil {
		_, _ = fmt.Fprintf(stderr, "gen: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "gen: tag %s matches the plugin manifests\n", *tag)
	return 0
}
