//go:build unix && !linux

package adapter

// systemProcReader reads processes through ps(1), the way darwin and the
// other unixes without /proc allow.
func systemProcReader() procReader { return psReader }
