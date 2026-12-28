package finalmask

import (
	"context"
	"net"
	"sync/atomic"

	"github.com/xtls/xray-core/transport/internet/finalmask/header/custom"
)

// standaloneHeader is header-custom in standalone mode. Its server answers a client's header packet while it reads,
// and gives an answer that can not be sent (to port 0, to an address without a route) as the error of the read. For
// whoever reads that is the end of the socket: one such packet, from anybody, shut the inbound. Here it is the end of
// that packet alone.
type standaloneHeader struct{ *custom.UDPStandaloneConfig }

func (m standaloneHeader) WrapPacketConnServer(ctx context.Context, conn net.PacketConn) (net.PacketConn, error) {
	socket := &readFailures{PacketConn: conn}
	masked, err := m.UDPStandaloneConfig.WrapPacketConnServer(ctx, socket)
	if err != nil {
		return nil, err
	}
	return &standaloneServerConn{masked, socket}, nil
}

// readFailures counts the reads that failed, to tell them from the mask's own errors.
type readFailures struct {
	net.PacketConn
	count atomic.Uint32
}

func (c *readFailures) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err != nil {
		c.count.Add(1)
	}
	return n, addr, err
}

type standaloneServerConn struct {
	net.PacketConn
	socket *readFailures
}

func (c *standaloneServerConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		before := c.socket.count.Load()
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err == nil || c.socket.count.Load() != before {
			return n, addr, err
		}
	}
}
