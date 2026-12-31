package wireguard

import (
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/hiddify/peerfallback"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-wireguard"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

// The fallback addresses of an endpoint with a single peer given by an IP address (see package
// peerfallback). A move sets the peer's address and makes one handshake there at once; a connection made
// for the old address, through a detour or a connected socket, is made again.

// peerFallback is the only peer's fallback addresses, on its port. They need a single peer given by an IP
// address.
func peerFallback(options option.WireGuardEndpointOptions) ([]netip.AddrPort, error) {
	if len(options.FallbackAddress) == 0 {
		return nil, nil
	}
	if len(options.Peers) != 1 || !M.ParseAddr(options.Peers[0].Address).IsValid() {
		return nil, E.New("wireguard: fallback_address needs a single peer with an IP address")
	}
	addresses := make([]netip.AddrPort, 0, len(options.FallbackAddress))
	for _, address := range options.FallbackAddress {
		addresses = append(addresses, netip.AddrPortFrom(address, options.Peers[0].Port))
	}
	return addresses, nil
}

func (w *Endpoint) setupPeerFallback(peers []wireguard.PeerOptions) {
	if len(w.fallbackTo) == 0 {
		return
	}
	endpoint := peers[0].Endpoint
	w.fallback = peerfallback.New(peerfallback.Options{
		Logger:    w.logger,
		Addresses: append([]netip.AddrPort{w.peers[0].address.AddrPort()}, w.fallbackTo...),
		Status:    w.peerStatus,
		Move:      func(address netip.AddrPort) bool { return w.moveTo(endpoint, M.SocksaddrFromNetIP(address)) },
	})
}

// moveTo makes address the only peer's. It reports whether that makes the detour's connection be made
// again, which reports a path change.
func (w *Endpoint) moveTo(endpoint wireguard.Endpoint, address M.Socksaddr) bool {
	var reconnects bool
	if w.detour != nil {
		w.detour.abort() // the move waits for a dial on its way
		reconnects = w.detour.reconnects(address)
	}
	w.hPeers.Load().peers[0].Move(func() { w.link.Move(endpoint, address) })
	return reconnects
}

// peerStatus is the latest handshake with a peer and the bytes sent to all.
func (w *Endpoint) peerStatus() (handshake time.Time, sent uint64) {
	peers := w.hPeers.Load()
	if peers == nil {
		return
	}
	for _, peer := range peers.peers {
		status := peer.Status()
		sent += status.Sent
		if status.Handshake.After(handshake) {
			handshake = status.Handshake
		}
	}
	return
}

// IpcGet returns the handshakes and the traffic of the peers in wireguard-go's UAPI format, as an
// AmneziaWG device gives them; WARP reads them from it.
func (w *Endpoint) IpcGet() (string, error) {
	peers := w.hPeers.Load()
	if peers == nil {
		return "", E.New("WireGuard is not ready yet")
	}
	var state strings.Builder
	for i, peer := range peers.peers {
		status := peer.Status()
		publicKey := peer.PublicKey()
		const digits = "0123456789abcdef"
		state.WriteString("public_key=")
		for _, b := range publicKey {
			state.WriteByte(digits[b>>4])
			state.WriteByte(digits[b&15])
		}
		if address := w.link.Address(peers.endpoints[i]); address.IsIP() {
			state.WriteString("\nendpoint=" + address.String())
		}
		var seconds, nanoseconds int64
		if !status.Handshake.IsZero() {
			seconds, nanoseconds = status.Handshake.Unix(), int64(status.Handshake.Nanosecond())
		}
		state.WriteString("\nlast_handshake_time_sec=" + strconv.FormatInt(seconds, 10))
		state.WriteString("\nlast_handshake_time_nsec=" + strconv.FormatInt(nanoseconds, 10))
		state.WriteString("\ntx_bytes=" + strconv.FormatUint(status.Sent, 10))
		state.WriteString("\nrx_bytes=" + strconv.FormatUint(status.Received, 10) + "\n")
	}
	return state.String(), nil
}
