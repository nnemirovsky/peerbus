package adapter

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// systemProcReader reads /proc, which gives the exact argument vector.
func systemProcReader() procReader {
	return func(pid int) (int, []string, error) { return readProc("/proc", pid) }
}

// readProc reads the parent and the arguments of pid from a /proc tree.
func readProc(root string, pid int) (int, []string, error) {
	dir := root + "/" + strconv.Itoa(pid)
	stat, err := os.ReadFile(dir + "/stat")
	if err != nil {
		return 0, nil, err
	}
	ppid, err := parseStatPPID(string(stat))
	if err != nil {
		return 0, nil, err
	}
	cmdline, err := os.ReadFile(dir + "/cmdline")
	if err != nil {
		return 0, nil, err
	}
	return ppid, splitCmdline(cmdline), nil
}

// parseStatPPID takes the parent pid out of a /proc/<pid>/stat line:
// "pid (comm) state ppid ...". The command name sits in parentheses and may
// hold spaces and parentheses itself, so the fields start after the last ")".
func parseStatPPID(stat string) (int, error) {
	end := strings.LastIndexByte(stat, ')')
	if end < 0 {
		return 0, errors.New("malformed stat line")
	}
	fields := strings.Fields(stat[end+1:])
	if len(fields) < 2 {
		return 0, errors.New("malformed stat line")
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, fmt.Errorf("malformed stat line: %w", err)
	}
	return ppid, nil
}

// splitCmdline splits a NUL-separated argument vector. A process may rewrite
// its title with a different layout; an empty vector then reads as none.
func splitCmdline(b []byte) []string {
	b = bytes.TrimRight(b, "\x00")
	if len(b) == 0 {
		return nil
	}
	parts := bytes.Split(b, []byte{0})
	argv := make([]string, len(parts))
	for i, p := range parts {
		argv[i] = string(p)
	}
	return argv
}
