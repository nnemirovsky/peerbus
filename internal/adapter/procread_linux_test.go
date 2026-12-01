package adapter

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestReadProc_Self reads the test process: its parent is the parent the
// kernel reports, and its arguments are the ones it was started with.
func TestReadProc_Self(t *testing.T) {
	ppid, args, err := readProc("/proc", os.Getpid())
	if err != nil {
		t.Skipf("/proc is not readable here: %v", err)
	}
	if ppid != os.Getppid() {
		t.Errorf("ppid = %d, want %d", ppid, os.Getppid())
	}
	if !slices.Equal(args, os.Args) {
		t.Errorf("args = %q, want %q", args, os.Args)
	}
	read := systemProcReader()
	if p, a, err := read(os.Getpid()); err != nil || p != ppid || !slices.Equal(a, args) {
		t.Errorf("systemProcReader()(self) = %d, %q, %v, want the same as readProc", p, a, err)
	}
}

func TestReadProc_Errors(t *testing.T) {
	if _, _, err := readProc("/proc", 1<<30); err == nil {
		t.Error("a process that does not exist read without an error")
	}
	root := t.TempDir()
	dir := filepath.Join(root, "7")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte("7 (x) S 3 "), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readProc(root, 7); err == nil {
		t.Error("a process without a cmdline read without an error")
	}
	if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte("claude\x00--channels\x00server:peerbus\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	ppid, args, err := readProc(root, 7)
	if err != nil || ppid != 3 || !slices.Equal(args, []string{"claude", "--channels", "server:peerbus"}) {
		t.Fatalf("readProc = %d, %q, %v", ppid, args, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cmdline"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, args, err := readProc(root, 7); err != nil || args != nil {
		t.Fatalf("an empty cmdline = %q, %v, want no arguments and no error", args, err)
	}
}

func TestParseStatPPID(t *testing.T) {
	tests := []struct {
		name string
		stat string
		want int
		ok   bool
	}{
		{"plain", "4242 (bash) S 4000 4242 4242 34816 4242 4194560", 4000, true},
		{"spaces in the name", "4242 (my prog) S 99 1 1", 99, true},
		{"parentheses in the name", "4242 (a) (b) S 77 1 1", 77, true},
		{"the name ends with a parenthesis", "4242 (x)) R 55 1 1", 55, true},
		{"a name that looks like the rest of the line", "4242 () S 1 (2) 3) R 5 6 7", 5, true},
		{"no parenthesis", "4242 bash S 4000", 0, false},
		{"nothing after the name", "4242 (bash)", 0, false},
		{"no parent", "4242 (bash) S", 0, false},
		{"a parent that is not a number", "4242 (bash) S x 1", 0, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseStatPPID(tc.stat)
			if (err == nil) != tc.ok || got != tc.want {
				t.Fatalf("parseStatPPID(%q) = %d, %v; want %d, ok=%v", tc.stat, got, err, tc.want, tc.ok)
			}
		})
	}
}
