package vless

import (
	"context"
	"net"

	"github.com/sagernet/sing-box/hiddify/muxcool"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// newMuxCool puts every connection of the outbound in Mux.Cool. XDRIVE needs it: Xray's server
// refuses any other VLESS request there, and a session per connection is slow and costly.
func (h *Outbound) newMuxCool() *muxcool.Client {
	return muxcool.NewClient(func(ctx context.Context) (net.Conn, error) {
		conn, err := h.transport.DialContext(ctx)
		if err != nil {
			return nil, err
		}
		if h.encryption != nil {
			encryptedConn, err := encryptionHandshake(ctx, h.encryption, conn)
			if err != nil {
				conn.Close()
				return nil, E.Cause(err, "encryption handshake")
			}
			conn = encryptedConn
		}
		muxConn, err := h.client.DialEarlyMuxConn(conn)
		if err != nil {
			conn.Close()
			return nil, err
		}
		return muxConn, nil
	})
}

func (h *vlessDialer) dialMuxCool(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		return h.muxCool.DialContext(ctx, destination)
	case N.NetworkUDP:
		packetConn, err := h.muxCool.ListenPacket(ctx, destination)
		if err != nil {
			return nil, err
		}
		return packetConn.(*muxcool.PacketConn), nil
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}
