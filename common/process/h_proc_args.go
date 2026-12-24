package process

import "bytes"

// hParseProcArgs returns the executable path of a macOS KERN_PROCARGS2 buffer: a 32-bit argument
// count, then the path, ended by a zero byte. It is empty when the buffer holds none.
func hParseProcArgs(args []byte) string {
	if len(args) <= 4 {
		return ""
	}
	path, _, _ := bytes.Cut(args[4:], []byte{0})
	return string(path)
}
