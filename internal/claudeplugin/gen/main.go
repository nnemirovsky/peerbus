// Command gen writes the files generated from internal/framing, or with
// -check-tag checks the plugin manifests and those files against a release tag.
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
// a failed write or check and 2 on a bad flag.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "repository root")
	tag := fs.String("check-tag", "", "check this release tag against the manifests and the generated files, write nothing")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "gen: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if *tag == "" {
		wrote, err := claudeplugin.Write(*root)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "gen: %v\n", err)
			return 1
		}
		for _, p := range wrote {
			_, _ = fmt.Fprintf(stdout, "gen: wrote %s\n", p)
		}
		return 0
	}
	if err := claudeplugin.CheckTag(*root, *tag); err != nil {
		_, _ = fmt.Fprintf(stderr, "gen: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "gen: tag %s matches the plugin manifests\n", *tag)
	return 0
}
