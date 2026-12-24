package process

import "golang.org/x/sys/unix"

// hExecPathFromArgs is the path the process was started with. The system looks up the running file
// and fails once an update has replaced and removed it: until its restart, an updated app matched no
// process rule. It returns err when this path is not known either.
func hExecPathFromArgs(pid uint32, err error) (string, error) {
	args, argsErr := unix.SysctlRaw("kern.procargs2", int(pid))
	if argsErr != nil {
		return "", err
	}
	path := hParseProcArgs(args)
	if path == "" {
		return "", err
	}
	return path, nil
}
