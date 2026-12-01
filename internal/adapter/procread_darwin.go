package adapter

import "golang.org/x/sys/unix"

// systemProcReader reads processes through sysctl: kern.proc.pid for the
// parent and kern.procargs2 for the argument vector, which keeps the
// boundaries between the arguments (ps(1) would join them into one string).
func systemProcReader() procReader { return readSysctl }

func readSysctl(pid int) (int, []string, error) {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return 0, nil, err
	}
	buf, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return 0, nil, err
	}
	argv, err := parseProcArgs2(buf)
	if err != nil {
		return 0, nil, err
	}
	return int(kp.Eproc.Ppid), argv, nil
}
