package masque

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	qtls "github.com/sagernet/sing-quic"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
)

// The handoff (Aether 20460e2, --handshake-via): Cloudflare tags a WARP session with the place
// its handshake came from, and the tag stays for the life of the QUIC connection. So the QUIC
// handshake and CONNECT-IP of an HTTP/3 connection go through a detour abroad (an outbound that
// carries UDP), and once CONNECT-IP is up the same connection moves, by QUIC connection
// migration, to a socket of the tunnel's own dialer: the traffic goes direct at full speed while
// the exit stays where the detour is. As Aether's:
//
//  1. the handshake and CONNECT-IP through the detour have HandshakeTimeout;
//  2. a DNS query goes through the tunnel and the move waits up to Settle for its answer, and
//     goes on without one;
//  3. a socket of the dialer (after the opener) is probed as a new path (PATH_CHALLENGE); a socket
//     that gets no answer in Try is dropped for another one, until Timeout;
//  4. once a path answers, the connection switches to it and stops using the detour, and DNS
//     queries, every other one padded to about a full datagram, go through the tunnel until one
//     is answered, within the same Timeout.
//
// A handoff that does not get there fails the connect, which is made again (through the detour)
// after the reconnect backoff; the tunnel never stays on the detour. Over HTTP/2 nothing moves:
// TCP cannot change its address.

// Defaults of the handoff, Aether's.
const (
	DefaultHandoffHandshakeTimeout = 10 * time.Second        // HANDSHAKE_TIMEOUT
	DefaultHandoffTimeout          = 10 * time.Second        // MIGRATE_TIMEOUT
	DefaultHandoffTry              = 1600 * time.Millisecond // MIGRATE_TRY
	DefaultHandoffSettle           = 1200 * time.Millisecond // SETTLE_TIME
)

// handoffResend is the time after which a query of the move is sent again, Aether's.
const handoffResend = 450 * time.Millisecond

// The padded query of the move is from handoffPadMin to handoffPadMax bytes long, Aether's
// jittered_pad_target: about a full datagram, which the new path has to carry.
const (
	handoffPadMin = 1060
	handoffPadMax = 1150
)

// HandoffOptions are the settings of the handoff; the zero value is off.
type HandoffOptions struct {
	// Detour is the dialer the handshake goes through, looked up at each connect; nil is off.
	Detour func(ctx context.Context) (N.Dialer, error)
	// DetourName names the detour in logs and errors.
	DetourName string
	// HandshakeTimeout is the most the QUIC handshake and CONNECT-IP through the detour take.
	HandshakeTimeout time.Duration
	// Timeout is the most the move to the dialer takes, from the first new path to the answer
	// that proves it.
	Timeout time.Duration
	// Try is how long a new socket has to answer before another one is tried.
	Try time.Duration
	// Settle is the most the move waits for an answer through the detour first; none when
	// negative.
	Settle time.Duration
}

// Enabled reports whether connections are handed off.
func (o HandoffOptions) Enabled() bool {
	return o.Detour != nil
}

// withDefaults is o with its zero durations set to the defaults.
func (o HandoffOptions) withDefaults() HandoffOptions {
	if o.HandshakeTimeout <= 0 {
		o.HandshakeTimeout = DefaultHandoffHandshakeTimeout
	}
	if o.Timeout <= 0 {
		o.Timeout = DefaultHandoffTimeout
	}
	if o.Try <= 0 {
		o.Try = DefaultHandoffTry
	}
	if o.Settle == 0 {
		o.Settle = DefaultHandoffSettle
	}
	return o
}

// handoffDialKey carries the *handoffDial of a handoff connect to dialQUIC.
type handoffDialKey struct{}

// handoffDial is what dialQUIC made for a handoff connect.
type handoffDial struct {
	access    sync.Mutex
	transport *quic.Transport
	conn      *quic.Conn
}

func (d *handoffDial) quicConn() *quic.Conn {
	d.access.Lock()
	defer d.access.Unlock()
	return d.conn
}

// dialQUIC is qtls.Dial, except in a handoff connect: there the connection gets a transport of
// its own that is not single-use, so its connection IDs are not empty (quic-go routes the
// packets of a second path by them) and it can add a path.
func dialQUIC(ctx context.Context, conn net.Conn, tlsConfig aTLS.Config, quicConfig *quic.Config, codec quic.PacketCodec) (*quic.Conn, error) {
	state, _ := ctx.Value(handoffDialKey{}).(*handoffDial)
	if state == nil {
		return qtls.Dial(ctx, conn, tlsConfig, quicConfig, codec)
	}
	stdConfig, err := tlsConfig.STDConfig()
	if err != nil {
		return nil, err
	}
	state.access.Lock()
	previous := state.transport
	state.transport, state.conn = nil, nil
	state.access.Unlock()
	if previous != nil { // the dial again without ECH
		_ = previous.Close()
	}
	transport := &quic.Transport{Conn: quic.WrapConnected(conn), PacketCodec: codec}
	quicConn, err := transport.Dial(ctx, conn.RemoteAddr(), stdConfig, quicConfig)
	if err != nil {
		_ = transport.Close()
		return nil, qtls.WrapError(err)
	}
	state.access.Lock()
	state.transport, state.conn = transport, quicConn
	state.access.Unlock()
	return quicConn, nil
}

// connectHandoff is ConnectTunnel over HTTP/3 with the handshake through the handoff's detour,
// and the connection then moved to the tunnel's dialer. The packet connection it returns closes
// all the handoff opened.
func (e *Tunnel) connectHandoff(ctx context.Context, tlsConfig aTLS.Config, quicConfig *quic.Config, connectURI string, endpoint net.Addr) (net.PacketConn, *http3.Transport, *connectip.Conn, *http.Response, error) {
	options := e.options.Handoff.withDefaults()
	detour, err := options.Detour(ctx)
	if err != nil {
		return nil, nil, nil, nil, E.Cause(err, "MASQUE handoff")
	}
	detourDialer := &handoffDetourDialer{Dialer: detour}
	state := &handoffDial{}
	handshakeCtx, cancel := context.WithTimeout(context.WithValue(ctx, handoffDialKey{}, state), options.HandshakeTimeout)
	// CONNECT-IP waits for its answer past the context (until the idle timeout): the connection is
	// closed when the time is up
	stop := context.AfterFunc(handshakeCtx, func() {
		if conn := state.quicConn(); conn != nil {
			_ = conn.CloseWithError(0, "handshake timeout")
		}
	})
	udpConn, tr, ipConn, rsp, err := connectTunnel(handshakeCtx, detourDialer, tlsConfig, quicConfig, connectURI, endpoint, false)
	if !stop() && err == nil { // the time ran out as CONNECT-IP was answered
		err = E.New("CONNECT-IP was answered as the time ran out")
	}
	cancel()
	moved := &handoffConn{PacketConn: udpConn}
	if state.transport != nil {
		moved.add(state.transport)
	}
	if udpConn == nil { // ConnectTunnel closed it, or never opened it
		_ = moved.Close()
		moved = nil
	}
	if err != nil {
		if handshakeCtx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
			err = E.New("no HTTP/3 connection in ", options.HandshakeTimeout, ": ", err)
		}
		return packetConnOrNil(moved), tr, ipConn, rsp, E.Cause(err, "MASQUE handoff: handshake through ", options.DetourName)
	}
	if rsp.StatusCode != http.StatusOK || state.conn == nil { // the caller reports the status
		return moved, tr, ipConn, rsp, nil
	}
	if err = e.handOff(ctx, options, state.conn, ipConn, moved, detourDialer.conn, endpoint); err != nil {
		return moved, tr, ipConn, rsp, E.Cause(err, "MASQUE handoff")
	}
	return moved, tr, ipConn, rsp, nil
}

// packetConnOrNil is conn as a net.PacketConn, nil when conn is nil.
func packetConnOrNil(conn *handoffConn) net.PacketConn {
	if conn == nil {
		return nil
	}
	return conn
}

// handOff moves conn, which runs over detour, to a socket of the tunnel's dialer (see the
// comment at the top). On success the move's reader has stopped, so the tunnel reads ipConn
// alone; on an error the caller closes everything.
func (e *Tunnel) handOff(ctx context.Context, options HandoffOptions, conn *quic.Conn, ipConn *connectip.Conn, moved *handoffConn, detour *detachableConn, endpoint net.Addr) error {
	source, resolvers, err := dataCheckRoute(e.options.Address, e.options.DataCheck.Resolvers)
	if err != nil {
		return err
	}
	var random [6]byte
	_, _ = rand.Read(random[:])
	settleID, moveID := binary.BigEndian.Uint16(random[0:]), binary.BigEndian.Uint16(random[2:])
	if moveID == settleID {
		moveID++
	}
	port := 49152 + binary.BigEndian.Uint16(random[4:])%16384
	settled, verified := make(chan struct{}, 1), make(chan struct{})
	go func() { // the move's reader: it stops at the answer that proves the new path
		buffer := make([]byte, max(int(e.options.MTU), DefaultMTU))
		for {
			n, err := ipConn.ReadPacket(buffer, true)
			if err != nil {
				return
			}
			switch {
			case isDNSProbeAnswer(buffer[:n], resolvers, port, moveID):
				close(verified)
				return
			case isDNSProbeAnswer(buffer[:n], resolvers, port, settleID):
				select {
				case settled <- struct{}{}:
				default:
				}
			case e.tunnelDevice != nil: // a packet of a flow that was open on the last connection
				_ = e.tunnelDevice.WritePacket(buffer[:n])
			}
		}
	}()
	closed := conn.Context().Done()

	if options.Settle > 0 {
		_, _ = ipConn.WritePacket(buildDNSProbe(source, resolvers[0], port, settleID))
		timer := time.NewTimer(options.Settle)
		select {
		case <-settled:
		case <-timer.C:
			e.logger.DebugContext(ctx, "MASQUE handoff: no answer through ", options.DetourName, " in ", options.Settle, ", moving anyway")
		case <-closed:
			timer.Stop()
			return E.New("the QUIC connection closed before the move: ", context.Cause(conn.Context()))
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
		timer.Stop()
	}

	deadline := time.Now().Add(options.Timeout)
	moveCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	local, err := e.movePath(moveCtx, options, conn, moved, endpoint)
	if err != nil {
		if moveCtx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
			return E.New("no path to ", endpoint, " from this line answered in ", options.Timeout, ": UDP may be blocked here, or ", options.DetourName, " reaches another Cloudflare server than this line does")
		}
		return err
	}
	if detour != nil {
		detour.detach() // the connection sends nothing more there
	}

	padded := buildPaddedDNSProbe(source, resolvers[0], port, moveID, handoffPadMin+randomBelow(handoffPadMax-handoffPadMin+1))
	small := buildDNSProbe(source, resolvers[0], port, moveID)
	ticker := time.NewTicker(handoffResend)
	defer ticker.Stop()
	for attempt := 0; ; attempt++ {
		probe := small
		if attempt%2 == 1 {
			probe = padded
		}
		_, _ = ipConn.WritePacket(append([]byte(nil), probe...)) // a copy: it lowers the TTL in place
		select {
		case <-verified:
			e.logger.InfoContext(ctx, "MASQUE: handshake through ", options.DetourName, ", moved to this line, ", local, " -> ", endpoint)
			return nil
		case <-ticker.C:
		case <-closed:
			return E.New("the QUIC connection closed while moving to this line: ", context.Cause(conn.Context()))
		case <-moveCtx.Done():
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return E.New("the connection moved to ", local, " but nothing came back through the tunnel in ", options.Timeout, ": UDP may be blocked here, or ", options.DetourName, " reaches another Cloudflare server than this line does")
		}
	}
}

// movePath opens sockets of the tunnel's dialer, one after another, until one answers as a new
// path of conn in options.Try, and switches conn to it, and returns the socket's address. Every
// path it opened is closed with moved: quic-go has no way to take a transport off a connection,
// and closing one closes the connection, so the socket of a path that did not answer is closed
// and its transport parked until then (see detachableConn).
func (e *Tunnel) movePath(ctx context.Context, options HandoffOptions, conn *quic.Conn, moved *handoffConn, endpoint net.Addr) (net.Addr, error) {
	for {
		rawConn, err := e.legDialer(false).ListenPacket(ctx, M.SocksaddrFromNet(endpoint)) // the opener goes first
		if err != nil {
			return nil, E.Cause(err, "open a socket on this line")
		}
		packetConn := newDetachableConn(WholePacketConn(rawConn))
		transport := &quic.Transport{Conn: packetConn}
		moved.add(&handoffPath{packetConn: packetConn, transport: transport})
		path, err := conn.AddPath(transport)
		if err != nil { // the server disabled migration, or the connection is gone
			packetConn.detach()
			return nil, E.Cause(err, "move the connection")
		}
		tryCtx, cancel := context.WithTimeout(ctx, options.Try)
		err = path.Probe(tryCtx)
		cancel()
		if err == nil {
			if err = path.Switch(); err != nil {
				_ = path.Close()
				packetConn.detach()
				return nil, E.Cause(err, "switch to the new path")
			}
			return packetConn.LocalAddr(), nil
		}
		_ = path.Close()
		packetConn.detach()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		select {
		case <-conn.Context().Done():
			return nil, E.New("the QUIC connection closed while moving to this line: ", context.Cause(conn.Context()))
		default:
		}
		e.logger.DebugContext(ctx, "MASQUE handoff: nothing came back to ", packetConn.LocalAddr(), " in ", options.Try, ", moving from another socket")
	}
}

// randomBelow is a random number from 0 to n-1.
func randomBelow(n int) int {
	value, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(value.Int64())
}

// handoffPath is a new path: its socket and its transport.
type handoffPath struct {
	packetConn net.PacketConn
	transport  *quic.Transport
}

// Close closes the socket first: the transport's reader then ends at once.
func (p *handoffPath) Close() error {
	err := p.packetConn.Close()
	_ = p.transport.Close()
	return err
}

// handoffConn is the packet connection of a handed-off connection: the detour's, which the
// connection was dialed on, and on Close the transports and sockets the handoff opened as well.
type handoffConn struct {
	net.PacketConn
	access  sync.Mutex
	closers []io.Closer
}

func (c *handoffConn) add(closer io.Closer) {
	c.access.Lock()
	defer c.access.Unlock()
	c.closers = append(c.closers, closer)
}

// Close closes the detour's packet connection first, so the reader of its transport ends at
// once, then the rest.
func (c *handoffConn) Close() error {
	var err error
	if c.PacketConn != nil {
		err = c.PacketConn.Close()
	}
	c.access.Lock()
	closers := c.closers
	c.closers = nil
	c.access.Unlock()
	for i := len(closers) - 1; i >= 0; i-- {
		_ = closers[i].Close()
	}
	return err
}

func (c *handoffConn) Upstream() any {
	return c.PacketConn
}

// handoffDetourDialer is the detour, with the packet connection it opens kept so the handoff
// can let go of it once the connection moved.
type handoffDetourDialer struct {
	N.Dialer
	conn *detachableConn
}

func (d *handoffDetourDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	// the detour does not see this handoff: a MASQUE tunnel as the detour would otherwise dial its
	// own QUIC connection into this handoff's state
	ctx = context.WithValue(ctx, handoffDialKey{}, (*handoffDial)(nil))
	conn, err := d.Dialer.ListenPacket(ctx, destination)
	if err != nil {
		return nil, err
	}
	d.conn = newDetachableConn(conn)
	return d.conn, nil
}

func (d *handoffDetourDialer) Upstream() any {
	return d.Dialer
}

// detachableConn is the packet connection of a path the QUIC connection no longer uses: the
// detour once the connection moved, or a socket that did not answer. Once detached, the
// connection under it is closed, writes are dropped, and reads wait for Close: quic-go keeps the
// transport of every path a connection had, and the reader of a transport closes the connection
// on a read error.
type detachableConn struct {
	net.PacketConn
	detached   chan struct{}
	detachOnce sync.Once
	closed     chan struct{}
	closeOnce  sync.Once
}

func (c *detachableConn) detach() {
	c.detachOnce.Do(func() {
		close(c.detached)
		_ = c.PacketConn.Close()
	})
}

func (c *detachableConn) isDetached() bool {
	select {
	case <-c.detached:
		return true
	default:
		return false
	}
}

func (c *detachableConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if !c.isDetached() {
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err == nil || !c.isDetached() {
			return n, addr, err
		}
	}
	<-c.closed
	return 0, nil, net.ErrClosed
}

func (c *detachableConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.isDetached() {
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, addr)
}

func (c *detachableConn) SetReadDeadline(t time.Time) error {
	if c.isDetached() {
		return nil
	}
	return c.PacketConn.SetReadDeadline(t)
}

func (c *detachableConn) SetDeadline(t time.Time) error {
	if c.isDetached() {
		return nil
	}
	return c.PacketConn.SetDeadline(t)
}

func (c *detachableConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	if c.isDetached() {
		return nil
	}
	return c.PacketConn.Close()
}

func newDetachableConn(conn net.PacketConn) *detachableConn {
	return &detachableConn{PacketConn: conn, detached: make(chan struct{}), closed: make(chan struct{})}
}
