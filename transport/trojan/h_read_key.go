package trojan

import (
	"net"
	"time"

	C "github.com/sagernet/sing-box/constant"
)

// hReadKey reads the key that a client sends first. The key can come in pieces: a transport that
// strips a header of its own (HTTP, PROXY protocol) hands over what came with it, and that can be one
// byte. It stops early at a byte no key has, so a web browser is passed to the fallback at once.
func hReadKey(conn net.Conn, key []byte) (n int, err error) {
	deadline := false
	for n < len(key) {
		var read int
		read, err = conn.Read(key[n:])
		for _, b := range key[n : n+read] {
			if !isKeyByte(b) {
				n += read
				return n, nil
			}
		}
		n += read
		if err != nil {
			if n > 0 { // what came is for the fallback
				err = nil
			}
			break
		}
		if n < len(key) && !deadline {
			deadline = conn.SetReadDeadline(time.Now().Add(C.TCPTimeout)) == nil
		}
	}
	if deadline {
		conn.SetReadDeadline(time.Time{})
	}
	return
}

func isKeyByte(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'f'
}
