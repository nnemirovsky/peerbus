//go:build !unix

package adapter

// systemProcReader is nil where processes cannot be read this way (windows):
// detection is not available and push is on only when PEERBUS_PUSH says so.
func systemProcReader() procReader { return nil }
