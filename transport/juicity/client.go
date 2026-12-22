/*
Copyright (C) 2025  dyhkwong

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.
*/

package juicity

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	qtls "github.com/sagernet/sing-quic"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
)

// DefaultKeepAlivePeriod keeps a connection with open streams (a long-lived, quiet TCP connection
// or UDP session) from reaching the QUIC idle timeout. Juicity has no heartbeat of its own; the
// reference client pings every 5 seconds and the reference server every 10.
const DefaultKeepAlivePeriod = 10 * time.Second

type ClientOptions struct {
	Context           context.Context
	Dialer            N.Dialer
	ServerAddress     M.Socksaddr
	TLSConfig         aTLS.Config // with ALPN `h3`
	QUICOptions       qtls.QUICOptions
	UUID              [16]byte
	Password          string
	CongestionControl string
	// Underlay sends UDP as datagrams beside the QUIC connection (h_underlay.go).
	Underlay bool
}

type Client struct {
	ctx               context.Context
	dialer            N.Dialer
	serverAddr        M.Socksaddr
	tlsConfig         aTLS.Config
	quicConfig        *quic.Config
	uuid              [16]byte
	password          string
	congestionControl string
	underlay          bool

	connAccess sync.Mutex
	// conns is one connection, and more while the server's stream limit is reached: the Juicity
	// specification requires a client to open a new connection then, and the reference server
	// allows 100 streams.
	conns     []*clientQUICConnection
	closeIdle atomic.Bool
	pending   *clientOffer
}

func NewClient(options ClientOptions) (*Client, error) {
	quicConfig := &quic.Config{
		DisablePathMTUDiscovery: !(runtime.GOOS == "windows" || runtime.GOOS == "linux" || runtime.GOOS == "android" || runtime.GOOS == "darwin"),
		KeepAlivePeriod:         DefaultKeepAlivePeriod,
	}
	qtls.ApplyQUICOptions(quicConfig, options.QUICOptions)
	congestionControl := options.CongestionControl
	switch congestionControl {
	case "":
		congestionControl = "bbr"
	case "cubic", "new_reno", "bbr":
	default:
		return nil, E.New("unknown congestion control algorithm: ", options.CongestionControl, " (expected bbr, cubic or new_reno)")
	}
	return &Client{
		ctx:               options.Context,
		dialer:            options.Dialer,
		serverAddr:        options.ServerAddress,
		tlsConfig:         options.TLSConfig,
		quicConfig:        quicConfig,
		uuid:              options.UUID,
		password:          options.Password,
		congestionControl: congestionControl,
		underlay:          options.Underlay,
	}, nil
}

// openStream opens a stream on a connection that has room for one, and makes a connection when
// there is none or when all have reached the server's stream limit. Without withStream it only
// takes a reference on a connection, which keeps it open as a stream does.
func (c *Client) openStream(ctx context.Context, withStream bool) (*clientQUICConnection, *quic.Stream, error) {
	for {
		c.connAccess.Lock()
		c.pruneLocked()
		for _, conn := range c.conns {
			if !conn.acquireStream() {
				continue
			}
			if !withStream {
				c.connAccess.Unlock()
				return conn, nil, nil
			}
			stream, err := conn.quicConn.OpenStream()
			if err == nil {
				conn.opened = true
				c.connAccess.Unlock()
				return conn, stream, nil
			}
			conn.cancelStream()
			if isStreamLimitReached(err) {
				if !conn.opened {
					// A new connection with no room: one more would not have any either.
					c.connAccess.Unlock()
					return nil, nil, E.Cause(err, "the server allows no streams")
				}
				continue
			}
			if conn.active() {
				c.connAccess.Unlock()
				return nil, nil, qtls.WrapError(err)
			}
		}
		// No connection, or all full: wait for a new one and try again. Other callers may take its
		// streams first; then the next round opens one more, until ctx ends.
		pending := c.pending
		if pending == nil {
			// A pending offer is shared by concurrent callers. Do not derive offerCtx
			// from the foreground request ctx: a timed-out request must stop waiting for
			// the shared result, but it must not tear down the background QUIC dial that
			// may still be reused by later requests. The connection attempt is owned by
			// the client lifetime context instead.
			offerCtx := c.ctx
			if offerCtx == nil {
				offerCtx = context.Background()
			}
			offerCtx, cancel := context.WithCancelCause(offerCtx)
			pending = &clientOffer{
				done:   make(chan struct{}),
				cancel: cancel,
			}
			c.pending = pending
			go c.completeOffer(pending, offerCtx, len(c.conns) > 0)
		}
		c.connAccess.Unlock()
		select {
		case <-pending.done:
			if pending.err != nil {
				return nil, nil, pending.err
			}
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
	}
}

func (c *Client) pruneLocked() {
	active := c.conns[:0]
	for _, conn := range c.conns {
		if conn.active() {
			active = append(active, conn)
		}
	}
	clear(c.conns[len(active):])
	c.conns = active
}

func isStreamLimitReached(err error) bool {
	var pointerErr *quic.StreamLimitReachedError
	var valueErr quic.StreamLimitReachedError
	return errors.As(err, &pointerErr) || errors.As(err, &valueErr)
}

func (c *Client) completeOffer(pending *clientOffer, offerCtx context.Context, overflow bool) {
	conn, err := c.offerNew(offerCtx, overflow)
	pending.cancel(nil)

	discardErr := err
	shouldDiscard := false
	c.connAccess.Lock()
	if pending.discarded {
		shouldDiscard = true
		if pending.cause != nil {
			discardErr = pending.cause
		}
		pending.err = discardErr
	} else {
		pending.err = err
		if err == nil {
			c.conns = append(c.conns, conn)
		}
	}
	if c.pending == pending {
		c.pending = nil
	}
	close(pending.done)
	c.connAccess.Unlock()

	if shouldDiscard && conn != nil {
		conn.closeWithError(discardErr)
	}
}

func (c *Client) offerNew(ctx context.Context, overflow bool) (*clientQUICConnection, error) {
	udpConn, err := c.dialer.DialContext(ctx, "udp", c.serverAddr)
	if err != nil {
		return nil, err
	}
	quicConn, err := qtls.Dial(ctx, udpConn, c.tlsConfig, c.quicConfig, nil)
	if err != nil {
		udpConn.Close()
		return nil, E.Cause(err, "open connection")
	}
	// quic-go does not close a socket it was given: a connection that ended by itself (idle, closed by
	// the server, a wrong password) left its socket, or its stream in a detour, open
	context.AfterFunc(quicConn.Context(), func() { udpConn.Close() })
	setCongestion(c.ctx, quicConn, c.congestionControl)
	conn := &clientQUICConnection{
		quicConn:  quicConn,
		rawConn:   udpConn,
		connDone:  make(chan struct{}),
		closeIdle: &c.closeIdle,
		overflow:  overflow,
		authReady: make(chan struct{}),
	}
	go func() {
		hErr := c.clientHandshake(conn)
		if hErr != nil {
			conn.closeWithError(hErr)
		}
	}()
	return conn, nil
}

// clientHandshake sends the authentication. The server does not answer it: a wrong UUID or
// password shows as the server closing the connection. In underlay mode the stream stays open
// for the keys of the UDP sessions.
func (c *Client) clientHandshake(parent *clientQUICConnection) error {
	defer close(parent.authReady)
	conn := parent.quicConn
	handshakeState := conn.ConnectionState()
	authToken, err := handshakeState.TLS.ExportKeyingMaterial(string(c.uuid[:]), []byte(c.password), 32)
	if err != nil {
		return E.Cause(err, "export keying material")
	}
	authStream, err := conn.OpenUniStream()
	if err != nil {
		return E.Cause(err, "open handshake stream")
	}
	authRequest := buf.NewSize(AuthenticateLen)
	common.Must(authRequest.WriteByte(Version))
	common.Must(authRequest.WriteByte(CommandAuthenticate))
	common.Must1(authRequest.Write(c.uuid[:]))
	common.Must1(authRequest.Write(authToken))
	_, err = authStream.Write(authRequest.Bytes())
	authRequest.Release()
	if c.underlay && err == nil {
		parent.authAccess.Lock()
		parent.authStream = authStream
		parent.authSent = time.Now()
		parent.authAccess.Unlock()
		return nil
	}
	authStream.Close()
	return err
}

func (c *Client) DialConn(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	conn, stream, err := c.openStream(ctx, true)
	if err != nil {
		return nil, err
	}
	return &clientConn{
		Stream:      stream,
		parent:      conn,
		destination: destination,
		network:     NetworkTCP,
		keepSession: qtls.KeepSessionFromContext(ctx),
	}, nil
}

// ListenPacket opens a UDP session: one stream that carries packets to and from any address.
// destination is only what the stream's request names; every packet carries its own address.
// In underlay mode the packets go beside the QUIC connection instead (h_underlay.go).
func (c *Client) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if c.underlay {
		return c.listenUnderlay(ctx), nil
	}
	conn, stream, err := c.openStream(ctx, true)
	if err != nil {
		return nil, err
	}
	return &udpPacketConn{
		Conn: &clientConn{
			Stream:      stream,
			parent:      conn,
			destination: destination,
			network:     NetworkUDP,
			keepSession: qtls.KeepSessionFromContext(ctx),
		},
	}, nil
}

func (c *Client) CloseWithError(err error) error {
	c.connAccess.Lock()
	conns := c.conns
	c.conns = nil
	pending := c.pending
	if pending != nil {
		pending.discarded = true
		pending.cause = err
	}
	c.connAccess.Unlock()
	if pending != nil {
		pending.cancel(err)
	}
	for _, conn := range conns {
		conn.closeWithError(err)
	}
	return nil
}

func (c *Client) SetKeepIdleConnections(keep bool) {
	c.closeIdle.Store(!keep)
	if !keep {
		c.CloseIdleConnections()
	}
}

func (c *Client) CloseIdleConnections() {
	c.connAccess.Lock()
	conns := append([]*clientQUICConnection(nil), c.conns...)
	c.connAccess.Unlock()
	for _, conn := range conns {
		conn.access.Lock()
		closed := conn.streams == 0 && conn.markClosedLocked(os.ErrClosed)
		conn.access.Unlock()
		if closed {
			conn.closeTransport()
		}
	}
}

type clientOffer struct {
	done      chan struct{}
	cancel    func(error)
	err       error
	discarded bool
	cause     error
}

type clientQUICConnection struct {
	quicConn  *quic.Conn
	rawConn   io.Closer
	connDone  chan struct{}
	connErr   error
	access    sync.RWMutex
	streams   int
	closeIdle *atomic.Bool
	// overflow marks a connection that was opened because the others were full. It is closed as
	// soon as its last stream is.
	overflow bool
	// opened is set once a stream was opened on the connection. Guarded by Client.connAccess.
	opened bool
	// authReady is closed once the authentication was written. authStream is the open
	// authentication stream in underlay mode.
	authReady  chan struct{}
	authAccess sync.Mutex
	authStream *quic.SendStream
	authSent   time.Time
	// keySent is set once the first key of a UDP session was written.
	keySent bool
}

// underlayFirstKeyDelay is the least time between the authentication and the first key on its
// stream. The reference server reads the authentication through a bufio.Reader that it then
// drops, so a key that arrives with the authentication is lost and its session never opens.
const underlayFirstKeyDelay = 50 * time.Millisecond

// writeUnderlayAuth writes the key of a UDP session on the authentication stream.
func (c *clientQUICConnection) writeUnderlayAuth(ctx context.Context, record []byte) error {
	select {
	case <-c.authReady:
	case <-c.connDone:
		return c.connErr
	case <-ctx.Done():
		return ctx.Err()
	}
	c.authAccess.Lock()
	defer c.authAccess.Unlock()
	if c.authStream == nil {
		return E.New("authentication failed")
	}
	if !c.keySent {
		// Two round trips: the authentication has reached the server and been read.
		delay := max(2*c.quicConn.ConnectionStats().SmoothedRTT, underlayFirstKeyDelay)
		if wait := time.Until(c.authSent.Add(delay)); wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			}
		}
		c.keySent = true
	}
	_, err := c.authStream.Write(record)
	return qtls.WrapError(err)
}

func (c *clientQUICConnection) active() bool {
	select {
	case <-c.quicConn.Context().Done():
		return false
	default:
	}
	select {
	case <-c.connDone:
		return false
	default:
	}
	return true
}

func (c *clientQUICConnection) acquireStream() bool {
	c.access.Lock()
	defer c.access.Unlock()
	select {
	case <-c.connDone:
		return false
	default:
	}
	c.streams++
	return true
}

// cancelStream undoes acquireStream for a stream that could not be opened.
func (c *clientQUICConnection) cancelStream() {
	c.access.Lock()
	c.streams--
	c.access.Unlock()
}

func (c *clientQUICConnection) releaseStream(keepSession bool) {
	c.access.Lock()
	c.streams--
	closed := (c.overflow || c.closeIdle.Load() && !keepSession) && c.streams == 0 && c.markClosedLocked(os.ErrClosed)
	c.access.Unlock()
	if closed {
		c.closeTransport()
	}
}

func (c *clientQUICConnection) markClosedLocked(err error) bool {
	select {
	case <-c.connDone:
		return false
	default:
	}
	c.connErr = err
	close(c.connDone)
	return true
}

func (c *clientQUICConnection) closeWithError(err error) {
	c.access.Lock()
	if !c.markClosedLocked(err) {
		c.access.Unlock()
		return
	}
	c.access.Unlock()
	c.closeTransport()
}

func (c *clientQUICConnection) closeTransport() {
	_ = c.quicConn.CloseWithError(0, "")
	_ = c.rawConn.Close()
}

var (
	_ net.Conn      = (*clientConn)(nil)
	_ N.EarlyWriter = (*clientConn)(nil)
)

type clientConn struct {
	*quic.Stream
	parent         *clientQUICConnection
	destination    M.Socksaddr
	requestAccess  sync.Mutex
	requestWritten atomic.Bool
	network        byte
	keepSession    bool
	closeOnce      sync.Once
}

// NeedHandshakeForWrite makes sing-box write the request alone when the application sends
// nothing first (SSH, SMTP, FTP: the server speaks first), as the specification requires.
func (c *clientConn) NeedHandshakeForWrite() bool {
	return !c.requestWritten.Load()
}

func (c *clientConn) Read(b []byte) (int, error) {
	n, err := c.Stream.Read(b)
	return n, qtls.WrapError(err)
}

func (c *clientConn) Write(b []byte) (int, error) {
	if !c.requestWritten.Load() {
		written, err := c.writeRequest(b)
		if written {
			return len(b), nil
		} else if err != nil {
			return 0, err
		}
	}
	n, err := c.Stream.Write(b)
	return n, qtls.WrapError(err)
}

// writeRequest writes the request and b in one write. written is false, without an error, when
// another writer has sent the request meanwhile.
func (c *clientConn) writeRequest(b []byte) (written bool, err error) {
	c.requestAccess.Lock()
	defer c.requestAccess.Unlock()
	if c.requestWritten.Load() {
		return false, nil
	}
	request := buf.NewSize(1 + AddressSerializer.AddrPortLen(c.destination) + len(b))
	defer request.Release()
	common.Must(request.WriteByte(c.network))
	err = AddressSerializer.WriteAddrPort(request, c.destination)
	if err != nil {
		return false, err
	}
	common.Must1(request.Write(b))
	_, err = c.Stream.Write(request.Bytes())
	if err != nil {
		// Not a reason to close the connection: the other streams are fine when only this one
		// was closed or timed out, and a dead connection is seen by active().
		return false, qtls.WrapError(err)
	}
	c.requestWritten.Store(true)
	return true, nil
}

func (c *clientConn) Close() error {
	c.Stream.CancelRead(0)
	err := c.Stream.Close()
	// quic-go's Stream.Close does not unblock a Write blocked on flow control,
	// but a past write deadline does; buffered data and the FIN are unaffected.
	c.Stream.SetWriteDeadline(time.Now())
	c.closeOnce.Do(func() { c.parent.releaseStream(c.keepSession) })
	return err
}

func (c *clientConn) LocalAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *clientConn) RemoteAddr() net.Addr {
	return c.destination
}
