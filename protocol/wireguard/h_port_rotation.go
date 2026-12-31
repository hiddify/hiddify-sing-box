package wireguard

import (
	"github.com/sagernet/sing-box/hiddify/portroam"
	"github.com/sagernet/sing-box/hiddify/portrotate"
	N "github.com/sagernet/sing/common/network"
)

// rotatePorts is dialer with a new local port after port_rotation packets (package portrotate). A session that roams
// between the addresses of WARP has its own way.
func (w *Endpoint) rotatePorts(dialer N.Dialer, roamer *portroam.Roamer) N.Dialer {
	if w.rotation == 0 || roamer != nil {
		return dialer
	}
	return portrotate.Dialer(dialer, w.rotation, func() {
		if list := w.hPeers.Load(); list != nil && len(list.peers) == 1 {
			list.peers[0].Rekey()
		}
	})
}
