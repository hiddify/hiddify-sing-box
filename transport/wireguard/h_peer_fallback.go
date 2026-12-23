package wireguard

import (
	"encoding/hex"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/hiddify/peerfallback"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/wireguard-go/conn"
)

// The fallback addresses of an endpoint with a single peer given by an IP address (see package
// peerfallback). A move sets the peer's endpoint in the device and starts a handshake there at
// once; a bind connected to the peer's address dials the new one.

type peerFallback = peerfallback.Fallback

func newPeerFallback(e *Endpoint, bind conn.Bind) *peerFallback {
	if len(e.options.PeerFallback) == 0 || len(e.peers) != 1 || !e.peers[0].endpoint.IsValid() {
		return nil
	}
	clientBind, isClient := bind.(*ClientBind)
	if isClient && !clientBind.hasPeerAddress() {
		clientBind = nil
	}
	return peerfallback.New(peerfallback.Options{
		Logger:    e.options.Logger,
		Addresses: append([]netip.AddrPort{e.peers[0].endpoint}, e.options.PeerFallback...),
		Status:    e.peerStatus,
		Move:      func(address netip.AddrPort) bool { return e.moveTo(clientBind, address) },
	})
}

// moveTo makes address the only peer's and starts one handshake there, at once, not at the next retry in
// 5 seconds. clientBind is nil when the bind is not connected to the peer.
//
// The session keys go before the address is set: that may start the handshake itself, for the packets
// that wait, and the device then does not start another. Dropped after it, they took the first handshake
// with them: the peer refused the second one, milliseconds later, and its answer to the first was not
// awaited any more, so nothing went through until the retry (hiddify-app#3039, as in transport/awg). The
// discovery that follows the reconnect renewed them once more.
func (e *Endpoint) moveTo(clientBind *ClientBind, address netip.AddrPort) bool {
	e.handshakeAccess.Lock()
	defer e.handshakeAccess.Unlock()
	if clientBind != nil && clientBind.moveTo(address) {
		e.moved = true
	}
	if wgDevice := e.device.Load(); wgDevice != nil {
		peer, loaded := wgDevice.LookupActivePeer(e.peers[0].publicKey)
		if loaded {
			peer.ExpireCurrentKeypairs()
		}
		if err := wgDevice.IpcSet("public_key=" + hex.EncodeToString(e.peers[0].publicKey[:]) + "\nupdate_only=true\nendpoint=" + address.String()); err != nil {
			e.options.Logger.Error("set the peer's address: ", err)
		}
		if loaded {
			peer.SendHandshakeInitiation(false)
		}
	}
	return clientBind != nil
}

// setFallbackReserved gives the peer's reserved bytes to its fallback addresses. A bind keeps
// them by address (the standard bind has no other source), so a peer moved to a fallback address
// was sent WireGuard messages without them, and its answers kept theirs.
func (e *Endpoint) setFallbackReserved(bind conn.Bind) {
	if len(e.peers) != 1 || e.peers[0].reserved == [3]uint8{} {
		return
	}
	for _, address := range e.options.PeerFallback {
		bind.SetReservedForEndpoint(address, e.peers[0].reserved)
	}
}

// pathChanged is called when the path to the peer may have changed: the fallback starts again
// from the peer's own address, and MTU discovery runs again.
func (e *Endpoint) pathChanged() {
	if e.fallback.PathChanged() {
		return // the bind dials the first address, which calls pathChanged again
	}
	e.mtuProbe.pathChanged()
}

// moveTo makes the bind send to address: the connection through the dialer, if there is one, is made
// again, and that reports a path change.
func (c *ClientBind) moveTo(address netip.AddrPort) bool {
	c.connAccess.Lock()
	c.destination = M.SocksaddrFromNetIP(address)
	current := c.conn.Load()
	c.connAccess.Unlock()
	if current != nil {
		current.Close()
	}
	return current != nil
}

func (e *Endpoint) peerStatus() (time.Time, uint64) {
	state, err := e.IpcGet()
	if err != nil {
		return time.Time{}, 0
	}
	return peerfallback.ParseStatus(state)
}
