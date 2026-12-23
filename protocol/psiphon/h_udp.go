package psiphon

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/pipe"
)

// UDP goes through the tunnel's udpgw channel (see Controller.DialUDP in the tunnel-core fork):
// the Psiphon server takes the port forwards to its udpgw address (127.0.0.1:7300) itself and
// sends each datagram from its own UDP socket. A udpgw flow is connected to one IP address and
// port, and the protocol carries no domain names.

// errQUIC refuses UDP to port 443. QUIC over udpgw rides the tunnel's TCP connection and is
// slower than the TCP the browser falls back to, through the same tunnel. The QUIC connection of a
// tunnel (adapter.IsTunnelQUIC) has no such fallback and is carried.
var errQUIC = E.New("QUIC (UDP port 443) is not carried by psiphon: the browser falls back to TCP")

// flowIdleTimeout closes a flow of a packet connection that sent and received nothing for that
// long. The server drops its side after 30 s idle and opens it again on the next datagram.
const flowIdleTimeout = 2 * time.Minute

func isQUIC(destination M.Socksaddr) bool {
	return destination.Port == 443
}

// resolveUDP returns the IP address a UDP flow to destination goes to.
func (h *Outbound) resolveUDP(ctx context.Context, destination M.Socksaddr) (netip.Addr, error) {
	if destination.IsIP() {
		return destination.Addr.Unmap(), nil
	}
	if h.dnsRouter == nil {
		return netip.Addr{}, E.New("no DNS router to resolve ", destination.Fqdn)
	}
	addresses, err := h.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
	if err != nil {
		return netip.Addr{}, err
	}
	if len(addresses) == 0 {
		return netip.Addr{}, E.New("no address for ", destination.Fqdn)
	}
	return addresses[0].Unmap(), nil
}

func (h *Outbound) dialUDP(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	if isQUIC(destination) && !adapter.IsTunnelQUIC(ctx) {
		return nil, errQUIC
	}
	address, err := h.resolveUDP(ctx, destination)
	if err != nil {
		return nil, err
	}
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	return h.psiphon.DialUDP(netip.AddrPortFrom(address, destination.Port).String())
}

// ListenPacketWithDestination answers the address a domain resolved to, so that the router maps
// the replies back to the domain.
func (h *Outbound) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	if isQUIC(destination) && !adapter.IsTunnelQUIC(ctx) {
		return nil, netip.Addr{}, errQUIC
	}
	address, err := h.resolveUDP(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	return newUDPGWPacketConn(h.logger, h.psiphon.DialUDP, adapter.IsTunnelQUIC(ctx)), address, nil
}

// udpgwPacketConn is an unconnected packet connection over udpgw: it opens a flow for each
// destination it writes to and keeps it until the flow is idle or the connection closes.
type udpgwPacketConn struct {
	logger    logger.Logger
	dial      func(address string) (net.Conn, error)
	carryQUIC bool // datagrams to port 443 are a tunnel's, not a browser's: see errQUIC
	incoming  chan udpgwPacket
	deadline  pipe.Deadline
	done      chan struct{}

	access    sync.Mutex
	flows     map[netip.AddrPort]*udpgwFlowConn
	closed    bool
	closeOnce sync.Once
	err       error // why the connection closed, when a flow failed
}

type udpgwPacket struct {
	payload []byte
	source  netip.AddrPort
}

type udpgwFlowConn struct {
	net.Conn
	address    netip.AddrPort
	lastActive atomic.Int64 // unix nanoseconds
	closing    atomic.Bool  // closed by the packet connection, not by the tunnel
}

func (f *udpgwFlowConn) touch() { f.lastActive.Store(time.Now().UnixNano()) }

func newUDPGWPacketConn(logger logger.Logger, dial func(address string) (net.Conn, error), carryQUIC bool) *udpgwPacketConn {
	return &udpgwPacketConn{
		logger:    logger,
		dial:      dial,
		carryQUIC: carryQUIC,
		incoming:  make(chan udpgwPacket, 64),
		deadline:  pipe.MakeDeadline(),
		done:      make(chan struct{}),
		flows:     make(map[netip.AddrPort]*udpgwFlowConn),
	}
}

func (c *udpgwPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case packet := <-c.incoming:
		return copy(p, packet.payload), net.UDPAddrFromAddrPort(packet.source), nil
	case <-c.done:
		return 0, nil, c.closeError()
	case <-c.deadline.Wait():
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (c *udpgwPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	destination := M.SocksaddrFromNet(addr)
	if !destination.IsIP() {
		// a later datagram of the session to a domain (FakeIP mapped back): udpgw has no names
		c.logger.Debug("psiphon: dropped UDP packet to non-IP destination ", destination)
		return len(p), nil
	}
	if isQUIC(destination) && !c.carryQUIC {
		c.logger.Debug("psiphon: dropped QUIC packet to ", destination)
		return len(p), nil
	}
	flow, err := c.flow(netip.AddrPortFrom(destination.Addr.Unmap(), destination.Port))
	if err != nil {
		return 0, err
	}
	flow.touch()
	if _, err = flow.Write(p); err != nil {
		c.fail(flow, err)
		return 0, err
	}
	return len(p), nil
}

func (c *udpgwPacketConn) flow(address netip.AddrPort) (*udpgwFlowConn, error) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return nil, c.closeErrorLocked()
	}
	if flow := c.flows[address]; flow != nil {
		return flow, nil
	}
	c.closeIdleLocked()
	conn, err := c.dial(address.String())
	if err != nil {
		return nil, E.Cause(err, "open udpgw flow to ", address)
	}
	flow := &udpgwFlowConn{Conn: conn, address: address}
	flow.touch()
	c.flows[address] = flow
	go c.readFlow(flow)
	return flow, nil
}

func (c *udpgwPacketConn) closeIdleLocked() {
	idleSince := time.Now().Add(-flowIdleTimeout).UnixNano()
	for address, flow := range c.flows {
		if flow.lastActive.Load() < idleSince {
			delete(c.flows, address)
			flow.closing.Store(true)
			flow.Close()
		}
	}
}

func (c *udpgwPacketConn) readFlow(flow *udpgwFlowConn) {
	buffer := make([]byte, 65535)
	for {
		n, err := flow.Read(buffer)
		if err != nil {
			if !flow.closing.Load() {
				c.fail(flow, err) // the udpgw channel closed with its tunnel
			}
			return
		}
		flow.touch()
		packet := udpgwPacket{payload: append([]byte(nil), buffer[:n]...), source: flow.address}
		select {
		case c.incoming <- packet:
		case <-c.done:
			return
		}
	}
}

// fail closes the connection when a flow fails. A flow fails only when the tunnel's udpgw channel
// closes (the tunnel was lost): its other flows end with it, and a reader would wait forever.
func (c *udpgwPacketConn) fail(flow *udpgwFlowConn, err error) {
	c.access.Lock()
	if c.err == nil && !c.closed {
		c.err = E.Cause(err, "udpgw flow to ", flow.address)
	}
	c.access.Unlock()
	c.Close()
}

func (c *udpgwPacketConn) closeError() error {
	c.access.Lock()
	defer c.access.Unlock()
	return c.closeErrorLocked()
}

func (c *udpgwPacketConn) closeErrorLocked() error {
	if c.err != nil {
		return c.err
	}
	return net.ErrClosed
}

func (c *udpgwPacketConn) Close() error {
	c.closeOnce.Do(func() {
		c.access.Lock()
		c.closed = true
		flows := c.flows
		c.flows = nil
		c.access.Unlock()
		close(c.done)
		for _, flow := range flows {
			flow.closing.Store(true)
			flow.Close()
		}
	})
	return nil
}

func (c *udpgwPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4zero}
}

func (c *udpgwPacketConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}

func (c *udpgwPacketConn) SetReadDeadline(t time.Time) error {
	c.deadline.Set(t)
	return nil
}

func (c *udpgwPacketConn) SetWriteDeadline(time.Time) error {
	return nil
}
