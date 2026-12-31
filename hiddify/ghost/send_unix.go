//go:build unix

package ghost

import (
	"io"
	"syscall"

	"golang.org/x/sys/unix"
)

// sendUrgent sends b in one piece, its last byte as TCP urgent data.
func sendUrgent(raw syscall.RawConn, b []byte) (n int, err error) {
	writeErr := raw.Write(func(fd uintptr) bool {
		for {
			n, err = unix.SendmsgN(int(fd), b, nil, nil, unix.MSG_OOB)
			if err != unix.EINTR {
				break
			}
		}
		return err != unix.EAGAIN
	})
	if writeErr != nil {
		return 0, writeErr
	}
	if err != nil {
		return 0, err
	}
	if n < len(b) {
		return n, io.ErrShortWrite
	}
	return n, nil
}
