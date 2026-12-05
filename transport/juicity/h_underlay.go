package juicity

// Underlay is the reference implementation's second way to carry UDP: datagrams encrypted with a
// key the client chose, sent from a UDP socket of their own to the server's port, beside the QUIC
// connection. It is not in the Juicity specification; this follows the reference server
// (github.com/juicity/juicity/server) and client (github.com/daeuniverse/outbound/protocol/juicity).
//
//   - The client picks a 32-byte salt whose first two bytes are 0 (so the server's QUIC stack sees a
//     packet that is not QUIC) and a 32-byte key, and writes salt, key and the destination (as in
//     a stream request) on the authentication stream, after the authentication. The stream stays
//     open for more.
//   - Every datagram is the shadowsocks AEAD UDP format with chacha20-poly1305: salt, then the
//     payload sealed with HKDF-SHA1(key, salt, "juicity-reused-info") and a zero nonce. Salts
//     begin with two zero bytes in both directions.
//   - The server finds the key by the salt of the first datagram from a new source address, and
//     from then on that source address is a session with that destination.
//
// The reference server forwards the first datagram of a session without decrypting it. So the
// client here sends an empty datagram first, which this server drops and the reference server
// sends to the destination as 48 bytes of noise, and no payload is lost with either. The reference
// server also handles every datagram in a goroutine of its own, so a datagram sent right after
// the empty one can be handled first, open the session with an unknown salt, and lose it all; the
// first payload waits underlayHelloGap after the empty datagram.

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	qtls "github.com/sagernet/sing-quic"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	underlaySaltLen = 32
	underlayKeyLen  = chacha20poly1305.KeySize
	underlayTagLen  = chacha20poly1305.Overhead
	// underlayMaxSessions bounds the sessions of one inbound, those still waiting for their key
	// included: anyone can send a datagram that is not QUIC.
	underlayMaxSessions = 4096
	underlayQueueLen    = 256
	// underlaySetupTimeout bounds the wait for a QUIC connection and the socket of a new session.
	underlaySetupTimeout = 10 * time.Second
	underlayHelloGap     = 10 * time.Millisecond
)

var (
	underlayInfo  = []byte("juicity-reused-info")
	underlayNonce [chacha20poly1305.NonceSize]byte
)

// IsUnderlayPacket reports a datagram that a QUIC stack would not take: the QUIC fixed bit is
// unset.
func IsUnderlayPacket(b []byte) bool {
	return len(b) > 0 && b[0]&0x40 == 0
}

func underlayCipher(key []byte, salt []byte) (cipher.AEAD, error) {
	subKey := make([]byte, underlayKeyLen)
	_, err := io.ReadFull(hkdf.New(sha1.New, key, salt, underlayInfo), subKey)
	if err != nil {
		return nil, err
	}
	return chacha20poly1305.New(subKey)
}

func newUnderlaySalt() []byte {
	salt := make([]byte, underlaySaltLen)
	_, _ = rand.Read(salt[2:])
	return salt
}

// underlaySeal returns salt, then payload sealed with key.
func underlaySeal(key []byte, salt []byte, payload []byte) ([]byte, error) {
	aeadCipher, err := underlayCipher(key, salt)
	if err != nil {
		return nil, err
	}
	packet := make([]byte, underlaySaltLen, underlaySaltLen+len(payload)+underlayTagLen)
	copy(packet, salt)
	return aeadCipher.Seal(packet, underlayNonce[:], payload, nil), nil
}

// underlayOpen opens packet in place and returns its payload.
func underlayOpen(key []byte, packet []byte) ([]byte, error) {
	if len(packet) < underlaySaltLen+underlayTagLen {
		return nil, E.New("short underlay packet")
	}
	aeadCipher, err := underlayCipher(key, packet[:underlaySaltLen])
	if err != nil {
		return nil, err
	}
	ciphertext := packet[underlaySaltLen:]
	return aeadCipher.Open(ciphertext[:0], underlayNonce[:], ciphertext, nil)
}

// underlayAuth is what the client writes on the authentication stream for one session.
type underlayAuth struct {
	salt        [underlaySaltLen]byte
	key         []byte
	destination M.Socksaddr
	// ctx carries the user, on the server.
	ctx context.Context
}

func (a *underlayAuth) encode() ([]byte, error) {
	record := buf.NewSize(underlaySaltLen + underlayKeyLen + AddressSerializer.AddrPortLen(a.destination))
	defer record.Release()
	record.Write(a.salt[:])
	record.Write(a.key)
	err := AddressSerializer.WriteAddrPort(record, a.destination)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), record.Bytes()...), nil
}

func readUnderlayAuth(reader io.Reader) (*underlayAuth, error) {
	var head [underlaySaltLen + underlayKeyLen]byte
	_, err := io.ReadFull(reader, head[:])
	if err != nil {
		return nil, err
	}
	destination, err := AddressSerializer.ReadAddrPort(reader)
	if err != nil {
		return nil, err
	}
	auth := &underlayAuth{
		key:         append([]byte(nil), head[underlaySaltLen:]...),
		destination: destination,
	}
	copy(auth.salt[:], head[:underlaySaltLen])
	return auth, nil
}

// --- client

var _ net.PacketConn = (*underlayPacketConn)(nil)

type underlayPacket struct {
	payload []byte
	source  M.Socksaddr
}

// underlayPacketConn is a UDP session of a client in underlay mode: one session at the server,
// with a socket of its own, for every destination written to.
type underlayPacketConn struct {
	client       *Client
	ctx          context.Context
	keepSession  bool
	access       sync.Mutex
	flows        map[M.Socksaddr]*underlayFlow
	packets      chan underlayPacket
	done         chan struct{}
	closeOnce    sync.Once
	readDeadline pipe.Deadline
}

type underlayFlow struct {
	conn        net.Conn
	readyAt     time.Time
	parent      *clientQUICConnection
	key         []byte
	destination M.Socksaddr
}

func (c *Client) listenUnderlay(ctx context.Context) *underlayPacketConn {
	return &underlayPacketConn{
		client:       c,
		ctx:          ctx,
		keepSession:  qtls.KeepSessionFromContext(ctx),
		flows:        make(map[M.Socksaddr]*underlayFlow),
		packets:      make(chan underlayPacket, underlayQueueLen),
		done:         make(chan struct{}),
		readDeadline: pipe.MakeDeadline(),
	}
}

func (c *underlayPacketConn) flow(destination M.Socksaddr) (*underlayFlow, error) {
	c.access.Lock()
	defer c.access.Unlock()
	select {
	case <-c.done:
		return nil, net.ErrClosed
	default:
	}
	if flow := c.flows[destination]; flow != nil {
		return flow, nil
	}
	ctx, cancel := context.WithTimeout(c.ctx, underlaySetupTimeout)
	defer cancel()
	// The authentication goes on a QUIC connection, which stays open while the session does.
	parent, _, err := c.client.openStream(ctx, false)
	if err != nil {
		return nil, err
	}
	auth := &underlayAuth{
		key:         make([]byte, underlayKeyLen),
		destination: destination,
	}
	copy(auth.salt[:], newUnderlaySalt())
	_, _ = rand.Read(auth.key)
	flow, err := c.client.openUnderlayFlow(ctx, parent, auth)
	if err != nil {
		parent.releaseStream(c.keepSession)
		return nil, err
	}
	c.flows[destination] = flow
	go c.loopRead(flow)
	return flow, nil
}

func (c *Client) openUnderlayFlow(ctx context.Context, parent *clientQUICConnection, auth *underlayAuth) (*underlayFlow, error) {
	record, err := auth.encode()
	if err != nil {
		return nil, err
	}
	err = parent.writeUnderlayAuth(ctx, record)
	if err != nil {
		return nil, E.Cause(err, "underlay: send key")
	}
	conn, err := c.dialer.DialContext(ctx, N.NetworkUDP, c.serverAddr)
	if err != nil {
		return nil, E.Cause(err, "underlay: open socket")
	}
	// An empty datagram with the announced salt opens the session (see the package comment).
	hello, err := underlaySeal(auth.key, auth.salt[:], nil)
	if err == nil {
		_, err = conn.Write(hello)
	}
	if err != nil {
		conn.Close()
		return nil, E.Cause(err, "underlay: open session")
	}
	return &underlayFlow{
		conn:        conn,
		readyAt:     time.Now().Add(underlayHelloGap),
		parent:      parent,
		key:         auth.key,
		destination: auth.destination,
	}, nil
}

func (c *underlayPacketConn) loopRead(flow *underlayFlow) {
	buffer := make([]byte, 65535)
	for {
		n, err := flow.conn.Read(buffer)
		if err != nil {
			return
		}
		payload, err := underlayOpen(flow.key, buffer[:n])
		if err != nil {
			continue
		}
		packet := underlayPacket{payload: append([]byte(nil), payload...), source: flow.destination}
		select {
		case c.packets <- packet:
		case <-c.done:
			return
		default:
			// The reader is behind: drop, as a socket would.
		}
	}
}

func (c *underlayPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	select {
	case packet := <-c.packets:
		n = copy(p, packet.payload)
		if packet.source.IsFqdn() {
			return n, packet.source, nil
		}
		return n, packet.source.UDPAddr(), nil
	case <-c.done:
		return 0, nil, net.ErrClosed
	case <-c.readDeadline.Wait():
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (c *underlayPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	destination := M.SocksaddrFromNet(addr).Unwrap()
	flow, err := c.flow(destination)
	if err != nil {
		return 0, err
	}
	packet, err := underlaySeal(flow.key, newUnderlaySalt(), p)
	if err != nil {
		return 0, err
	}
	if wait := time.Until(flow.readyAt); wait > 0 {
		time.Sleep(wait)
	}
	_, err = flow.conn.Write(packet)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *underlayPacketConn) Close() error {
	c.closeOnce.Do(func() {
		c.access.Lock()
		close(c.done)
		flows := c.flows
		c.flows = nil
		c.access.Unlock()
		for _, flow := range flows {
			flow.conn.Close()
			flow.parent.releaseStream(c.keepSession)
		}
	})
	return nil
}

func (c *underlayPacketConn) LocalAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *underlayPacketConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}

func (c *underlayPacketConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return nil
}

func (c *underlayPacketConn) SetWriteDeadline(t time.Time) error {
	return nil
}

// --- server

// underlayServer takes the datagrams of an inbound that are not QUIC.
type underlayServer struct {
	ctx      context.Context
	logger   interface{ Debug(args ...any) }
	handler  ServiceHandler
	ttl      time.Duration
	rawConn  net.PacketConn
	access   sync.Mutex
	pending  map[[underlaySaltLen]byte]*underlayPending
	sessions map[netip.AddrPort]*underlaySession
}

type underlayPending struct {
	auth  *underlayAuth
	ready chan struct{}
	taken bool
	timer *time.Timer
}

func newUnderlayServer(ctx context.Context, logger interface{ Debug(args ...any) }, handler ServiceHandler, ttl time.Duration) *underlayServer {
	return &underlayServer{
		ctx:      ctx,
		logger:   logger,
		handler:  handler,
		ttl:      ttl,
		pending:  make(map[[underlaySaltLen]byte]*underlayPending),
		sessions: make(map[netip.AddrPort]*underlaySession),
	}
}

// pendingLocked returns the entry of salt, made to expire after ttl when it is new.
func (s *underlayServer) pendingLocked(salt [underlaySaltLen]byte) *underlayPending {
	entry := s.pending[salt]
	if entry != nil {
		return entry
	}
	entry = &underlayPending{ready: make(chan struct{})}
	entry.timer = time.AfterFunc(s.ttl, func() {
		s.access.Lock()
		if s.pending[salt] == entry {
			delete(s.pending, salt)
		}
		s.access.Unlock()
	})
	s.pending[salt] = entry
	return entry
}

// store keeps a key announced on an authentication stream until its first datagram comes, at most
// ttl.
func (s *underlayServer) store(auth *underlayAuth) {
	s.access.Lock()
	defer s.access.Unlock()
	if len(s.pending) >= underlayMaxSessions {
		return
	}
	entry := s.pendingLocked(auth.salt)
	if entry.auth == nil {
		entry.auth = auth
		close(entry.ready)
	}
}

// take returns the key announced with salt, waiting for it at most ttl: the first datagram may
// come before the authentication stream.
func (s *underlayServer) take(salt [underlaySaltLen]byte) *underlayAuth {
	s.access.Lock()
	entry := s.pendingLocked(salt)
	s.access.Unlock()
	timer := time.NewTimer(s.ttl)
	defer timer.Stop()
	select {
	case <-entry.ready:
	case <-timer.C:
	case <-s.ctx.Done():
	}
	s.access.Lock()
	defer s.access.Unlock()
	if s.pending[salt] == entry {
		delete(s.pending, salt)
		entry.timer.Stop()
	}
	if entry.auth == nil || entry.taken {
		return nil
	}
	entry.taken = true
	return entry.auth
}

// intercept is the QUIC listener's packet interceptor. It takes every datagram that is not QUIC.
func (s *underlayServer) intercept(b []byte, addr net.Addr) bool {
	if !IsUnderlayPacket(b) {
		return false
	}
	if len(b) < underlaySaltLen+underlayTagLen {
		return true
	}
	source := M.SocksaddrFromNet(addr).Unwrap().AddrPort()
	data := append([]byte(nil), b...)
	s.access.Lock()
	session := s.sessions[source]
	if session == nil {
		if len(s.sessions) >= underlayMaxSessions {
			s.access.Unlock()
			return true
		}
		session = &underlaySession{
			server:       s,
			source:       source,
			addr:         addr,
			in:           make(chan []byte, underlayQueueLen),
			done:         make(chan struct{}),
			readDeadline: pipe.MakeDeadline(),
		}
		s.sessions[source] = session
		var salt [underlaySaltLen]byte
		copy(salt[:], data)
		go s.startSession(session, salt)
	}
	s.access.Unlock()
	select {
	case session.in <- data:
	default:
	}
	return true
}

func (s *underlayServer) startSession(session *underlaySession, salt [underlaySaltLen]byte) {
	auth := s.take(salt)
	if auth == nil {
		s.logger.Debug("underlay: no key for a datagram from ", session.source)
		session.Close()
		return
	}
	session.key = auth.key
	session.destination = auth.destination
	s.handler.NewPacketConnectionEx(auth.ctx, session, M.SocksaddrFromNetIP(session.source), auth.destination, func(error) {
		session.Close()
	})
}

func (s *underlayServer) Close() error {
	s.access.Lock()
	sessions := make([]*underlaySession, 0, len(s.sessions))
	for _, session := range s.sessions {
		sessions = append(sessions, session)
	}
	s.access.Unlock()
	for _, session := range sessions {
		session.Close()
	}
	return nil
}

var _ N.PacketConn = (*underlaySession)(nil)

// underlaySession is the datagrams from one source address, to the destination its key was
// announced with.
type underlaySession struct {
	server       *underlayServer
	source       netip.AddrPort
	addr         net.Addr
	in           chan []byte
	done         chan struct{}
	closeOnce    sync.Once
	readDeadline pipe.Deadline
	// key and destination are set before the session is handed to the router.
	key         []byte
	destination M.Socksaddr
}

func (s *underlaySession) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	for {
		select {
		case data := <-s.in:
			payload, err := underlayOpen(s.key, data)
			if err != nil || len(payload) == 0 {
				// A datagram of someone else, or the empty one that opens the session.
				continue
			}
			_, err = buffer.Write(payload)
			if err != nil {
				return M.Socksaddr{}, err
			}
			return s.destination, nil
		case <-s.done:
			return M.Socksaddr{}, net.ErrClosed
		case <-s.readDeadline.Wait():
			return M.Socksaddr{}, os.ErrDeadlineExceeded
		}
	}
}

func (s *underlaySession) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	packet, err := underlaySeal(s.key, newUnderlaySalt(), buffer.Bytes())
	if err != nil {
		return err
	}
	_, err = s.server.rawConn.WriteTo(packet, s.addr)
	return err
}

func (s *underlaySession) Close() error {
	s.closeOnce.Do(func() {
		close(s.done)
		s.server.access.Lock()
		if s.server.sessions[s.source] == s {
			delete(s.server.sessions, s.source)
		}
		s.server.access.Unlock()
	})
	return nil
}

func (s *underlaySession) LocalAddr() net.Addr {
	return s.server.rawConn.LocalAddr()
}

func (s *underlaySession) SetDeadline(t time.Time) error {
	return s.SetReadDeadline(t)
}

func (s *underlaySession) SetReadDeadline(t time.Time) error {
	s.readDeadline.Set(t)
	return nil
}

func (s *underlaySession) SetWriteDeadline(t time.Time) error {
	return nil
}
