//go:build !linux && !darwin

package adapter

// systemProcReader is nil where the argument vector of a process cannot be
// read exactly (windows, and the unixes other than linux and darwin, where
// ps(1) prints the arguments as one string and a prompt that holds a channel
// flag would read as the flag): detection is not available, and push is on
// only when PEERBUS_PUSH says so.
func systemProcReader() procReader { return nil }
