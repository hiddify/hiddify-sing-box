//go:build with_utls

package tls

import (
	"github.com/sagernet/sing-box/hiddify/ghost"

	utls "github.com/metacubex/utls"
)

// H: hPrepareGhost shapes the ClientHello of conn for the ghost mask it writes to, if there is one. It is
// the last change before the handshake: REALITY signs its ClientHello and shows an allowed name anyway,
// so its client does not call it.
func hPrepareGhost(conn *utls.UConn) error {
	if mask := ghost.Find(conn.NetConn()); mask != nil {
		return mask.Prepare(conn)
	}
	return nil
}
