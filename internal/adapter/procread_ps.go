//go:build unix

package adapter

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// psTimeout bounds one call of ps.
const psTimeout = 2 * time.Second

// psReader reads a process through ps(1), for the unixes without /proc. ps
// prints the arguments as one string, so the vector is that string split on
// whitespace, which is good enough for the flags looked for.
func psReader(pid int) (int, []string, error) {
	ppidOut, err := ps("ppid=", pid)
	if err != nil {
		return 0, nil, err
	}
	ppid, err := strconv.Atoi(strings.TrimSpace(ppidOut))
	if err != nil {
		return 0, nil, err
	}
	args, err := ps("args=", pid)
	if err != nil {
		return 0, nil, err
	}
	return ppid, strings.Fields(args), nil
}

func ps(column string, pid int) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), psTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ps", "-o", column, "-p", strconv.Itoa(pid)).Output()
	return string(out), err
}
