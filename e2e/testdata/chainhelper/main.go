// Command chainhelper stands in for Claude Code in the e2e suite: a process
// whose own argument vector carries the options a test wants the cc adapter to
// find (--dangerously-load-development-channels server:peerbus, -p), and that
// runs the adapter as its direct child with stdio passed through.
//
// Usage: chainhelper [options for the adapter to find] --exec COMMAND [ARGS...]
//
// Everything before --exec is ignored. A SIGTERM or SIGINT is passed on to the
// child, and the exit code is the child's.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	i := 0
	for i < len(args) && args[i] != "--exec" {
		i++
	}
	if i+1 >= len(args) {
		fmt.Fprintln(os.Stderr, "chainhelper: usage: chainhelper [options] --exec COMMAND [ARGS...]")
		return 2
	}
	cmd := exec.Command(args[i+1], args[i+2:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr

	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT)
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "chainhelper: %v\n", err)
		return 2
	}
	go func() {
		for sig := range sigs {
			_ = cmd.Process.Signal(sig)
		}
	}()
	if err := cmd.Wait(); err != nil {
		if cmd.ProcessState != nil {
			return cmd.ProcessState.ExitCode()
		}
		fmt.Fprintf(os.Stderr, "chainhelper: %v\n", err)
		return 2
	}
	return 0
}
