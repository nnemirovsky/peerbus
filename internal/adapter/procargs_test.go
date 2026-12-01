package adapter

import (
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"
)

// procArgs2 builds a kern.procargs2 buffer the way darwin lays it out: the
// count, the executable path, NUL padding, the arguments and the environment.
func procArgs2(argc int32, exec string, padding int, args, env []string) []byte {
	buf := binary.LittleEndian.AppendUint32(nil, uint32(argc))
	buf = append(buf, exec...)
	buf = append(buf, make([]byte, 1+padding)...)
	for _, s := range append(args, env...) {
		buf = append(append(buf, s...), 0)
	}
	return buf
}

func TestParseProcArgs2(t *testing.T) {
	prompt := []string{"claude", "Explain --channels server:peerbus", "", "--verbose"}
	tests := []struct {
		name string
		buf  []byte
		want []string
	}{
		{
			"a prompt with spaces stays one argument",
			procArgs2(4, "/usr/local/bin/claude", 7, prompt, []string{"HOME=/home/alice", "PEERBUS_PUSH=1"}),
			prompt,
		},
		{
			"node running the script",
			procArgs2(4, "/usr/local/bin/node", 3, []string{"node", "/usr/local/bin/claude", "--channels", "server:peerbus"}, nil),
			[]string{"node", "/usr/local/bin/claude", "--channels", "server:peerbus"},
		},
		{"no padding", procArgs2(1, "/bin/zsh", 0, []string{"-zsh"}, nil), []string{"-zsh"}},
		{"no arguments", procArgs2(0, "/bin/zsh", 2, nil, []string{"HOME=/home/alice"}), nil},
		{
			"the environment is not read",
			procArgs2(1, "/bin/zsh", 0, []string{"zsh"}, []string{"SECRET=" + strings.Repeat("s", 32)}),
			[]string{"zsh"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseProcArgs2(tc.buf)
			if err != nil {
				t.Fatalf("parseProcArgs2: %v", err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("argv = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParseProcArgs2_Malformed(t *testing.T) {
	full := procArgs2(2, "/usr/local/bin/claude", 2, []string{"claude", "--channels"}, nil)
	tests := []struct {
		name string
		buf  []byte
	}{
		{"empty", nil},
		{"shorter than the count", []byte{1, 0}},
		{"a negative count", procArgs2(-1, "/bin/zsh", 0, []string{"zsh"}, nil)},
		{"no end to the executable path", append(binary.LittleEndian.AppendUint32(nil, 1), "/bin/zsh"...)},
		{"fewer arguments than the count", procArgs2(3, "/bin/zsh", 0, []string{"zsh", "-l"}, nil)},
		{"the last argument cut off", full[:len(full)-1]},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := parseProcArgs2(tc.buf); !errors.Is(err, errProcArgs) {
				t.Fatalf("parseProcArgs2 = %q, %v, want errProcArgs", got, err)
			}
		})
	}
}
