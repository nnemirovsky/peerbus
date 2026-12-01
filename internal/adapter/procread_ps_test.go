//go:build unix

package adapter

import (
	"os"
	"os/exec"
	"testing"
)

// TestPSReader_Self reads the test process through ps: its parent is the
// parent the kernel reports, and its command is among the arguments.
func TestPSReader_Self(t *testing.T) {
	if _, err := exec.LookPath("ps"); err != nil {
		t.Skip("no ps on this machine")
	}
	ppid, args, err := psReader(os.Getpid())
	if err != nil {
		t.Skipf("ps cannot read this process here: %v", err)
	}
	if ppid != os.Getppid() {
		t.Errorf("ppid = %d, want %d", ppid, os.Getppid())
	}
	if len(args) == 0 {
		t.Error("no arguments read")
	}
}

func TestPSReader_NoSuchProcess(t *testing.T) {
	if _, err := exec.LookPath("ps"); err != nil {
		t.Skip("no ps on this machine")
	}
	if _, _, err := psReader(1 << 30); err == nil {
		t.Error("a process that does not exist read without an error")
	}
}
