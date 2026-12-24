package http2client

import (
	"time"

	C "github.com/sagernet/sing-box/constant"
	E "github.com/sagernet/sing/common/exceptions"
)

// hSettingsTimeout bounds the wait for the server's SETTINGS, a variable for the tests.
var hSettingsTimeout = C.TCPTimeout

// hExpectSettings closes a connection whose server finished TLS and never sent its SETTINGS, as one
// that a firewall cut after the handshake. Every stream waited for them, on this connection only: it
// has to go for the next stream to open another.
func (cc *clientConn) hExpectSettings(timeout time.Duration) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-cc.settings:
	case <-cc.done:
	case <-timer.C:
		cc.close(E.New("http2: no SETTINGS from the server"))
	}
}
