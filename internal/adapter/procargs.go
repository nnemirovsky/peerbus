package adapter

import (
	"bytes"
	"encoding/binary"
	"errors"
)

// errProcArgs is a kern.procargs2 buffer that does not have the expected
// layout.
var errProcArgs = errors.New("malformed kern.procargs2 buffer")

// parseProcArgs2 reads the argument vector out of the buffer that darwin's
// sysctl kern.procargs2 returns for a process: the argument count as a 32-bit
// integer, the path of the executable ended by a NUL, NUL padding, and then
// the arguments, each ended by a NUL (the environment follows and is not
// read). The count is in the byte order of the machine, and darwin runs on
// little-endian machines only. It is not tagged for darwin so that its tests
// run everywhere.
func parseProcArgs2(buf []byte) ([]string, error) {
	if len(buf) < 4 {
		return nil, errProcArgs
	}
	argc := int32(binary.LittleEndian.Uint32(buf))
	if argc < 0 {
		return nil, errProcArgs
	}
	rest := buf[4:]
	end := bytes.IndexByte(rest, 0)
	if end < 0 {
		return nil, errProcArgs
	}
	rest = bytes.TrimLeft(rest[end:], "\x00")
	var argv []string
	for range argc {
		end := bytes.IndexByte(rest, 0)
		if end < 0 {
			return nil, errProcArgs
		}
		argv = append(argv, string(rest[:end]))
		rest = rest[end+1:]
	}
	return argv, nil
}
