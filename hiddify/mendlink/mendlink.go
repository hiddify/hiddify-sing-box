// Copyright (C) 2026 Hiddify. GPL-3.0-or-later.

// Package mendlink puts package mend under any proxy with one setting that both ends share. The packets of a proxy over
// UDP are mended as they are. The connections of one over TCP travel as streams of a QUIC connection, which is mended,
// to the same port: TCP itself can not be mended, as the system has slowed down for a loss before anything else sees
// it. QUIC sends with BBR, on systems too that let no app choose what TCP does, and needs no root.
//
// Where UDP does not get through, the connections go over TCP as without it.
package mendlink

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/hiddify/mend"
	"github.com/sagernet/sing-box/hiddify/quicbbr"
	"github.com/sagernet/sing-box/hiddify/quicsilence"
	"github.com/sagernet/sing/common/baderror"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	packetChannel = 0
	streamChannel = 1
	protocol      = "mend"

	// a proxy's connection waits that long for UDP alone, and a line that does not carry it is left alone for a while
	headStart  = 600 * time.Millisecond
	forgetAway = 2 * time.Minute
)

// idleTimeout is how long the shared QUIC connection stays without a stream. Its keep-alives would hold it for good
// otherwise, also after the outbound it was made for was closed.
var idleTimeout = time.Minute

var quicConfig = &quic.Config{
	HandshakeIdleTimeout:           5 * time.Second,
	MaxIdleTimeout:                 40 * time.Second,
	KeepAlivePeriod:                12 * time.Second,
	MaxIncomingStreams:             1 << 60,
	MaxIncomingUniStreams:          -1,
	InitialPacketSize:              mend.MaxPayload,
	DisablePathMTUDiscovery:        true,
	InitialStreamReceiveWindow:     512 << 10,
	MaxStreamReceiveWindow:         8 << 20,
	InitialConnectionReceiveWindow: 1 << 20,
	MaxConnectionReceiveWindow:     16 << 20,
}

// The ends know each other by the password: a packet not sealed with it never gets to QUIC. TLS is there because QUIC
// has none without, so its certificate is made up, and not checked.
var certificate = sync.OnceValues(func() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Unix(0, 0), NotAfter: time.Now().AddDate(30, 0, 0)}
	content, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	return tls.Certificate{Certificate: [][]byte{content}, PrivateKey: key}, err
})

// stream is a proxy's connection.
type stream struct {
	*quic.Stream
	conn    *quic.Conn
	release func() // tells the client, once, that the stream ended; nil at the server
}

func (s *stream) Read(p []byte) (int, error) {
	n, err := s.Stream.Read(p)
	return n, baderror.WrapQUIC(err)
}

func (s *stream) Write(p []byte) (int, error) {
	n, err := s.Stream.Write(p)
	return n, baderror.WrapQUIC(err)
}

func (s *stream) LocalAddr() net.Addr  { return s.conn.LocalAddr() }
func (s *stream) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }
func (s *stream) CloseWrite() error    { return s.Stream.Close() }

func (s *stream) Close() error {
	s.CancelRead(0)
	err := s.Stream.Close()
	if s.release != nil {
		s.release()
	}
	return err
}

// hello is the first byte of a stream, so that the server sees it before the proxy says something.
const hello = 1

// Server is the server's end on one UDP socket.
type Server struct {
	conn     *mend.Conn
	quic     *quic.Transport
	listener *quic.Listener
	streams  chan net.Conn
	ctx      context.Context
	cancel   context.CancelFunc
}

func NewServer(conn net.PacketConn, password string) (*Server, error) {
	mended, err := mend.NewConn(conn, password, true, 0)
	if err != nil {
		return nil, err
	}
	made, err := certificate()
	if err != nil {
		return nil, err
	}
	transport := &quic.Transport{Conn: mended.Channel(streamChannel)}
	listener, err := transport.Listen(&tls.Config{Certificates: []tls.Certificate{made}, NextProtos: []string{protocol}, MinVersion: tls.VersionTLS13}, quicConfig)
	if err != nil {
		return nil, err
	}
	s := &Server{conn: mended, quic: transport, listener: listener, streams: make(chan net.Conn, 128)}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	go s.accept()
	return s, nil
}

// Packets are those of a proxy over UDP.
func (s *Server) Packets() net.PacketConn { return s.conn.Channel(packetChannel) }

func (s *Server) accept() {
	defer s.cancel()
	for {
		conn, err := s.listener.Accept(s.ctx)
		if err != nil {
			return
		}
		quicbbr.Use(conn)
		go func() {
			for {
				accepted, err := conn.AcceptStream(s.ctx)
				if err != nil {
					return
				}
				go func() {
					first := make([]byte, 1)
					_ = accepted.SetReadDeadline(time.Now().Add(10 * time.Second))
					if _, err := accepted.Read(first); err != nil || first[0] != hello {
						accepted.CancelRead(0)
						accepted.CancelWrite(0)
						return
					}
					_ = accepted.SetReadDeadline(time.Time{})
					select {
					case s.streams <- &stream{Stream: accepted, conn: conn}:
					case <-s.ctx.Done():
						accepted.CancelRead(0)
						accepted.CancelWrite(0)
					}
				}()
			}
		}()
	}
}

func (s *Server) Close() error {
	s.cancel()
	return E.Errors(s.listener.Close(), s.quic.Close(), s.conn.Close())
}

// Listener is a TCP listener that also gives the streams of the server.
func (s *Server) Listener(listener net.Listener) net.Listener {
	merged := &mergedListener{Listener: listener, server: s, accepted: make(chan accepted), done: make(chan struct{})}
	go merged.loop()
	return merged
}

type accepted struct {
	conn net.Conn
	err  error
}

type mergedListener struct {
	net.Listener
	server   *Server
	accepted chan accepted
	done     chan struct{}
	once     sync.Once
}

func (l *mergedListener) loop() {
	for {
		conn, err := l.Listener.Accept()
		select {
		case l.accepted <- accepted{conn, err}:
		case <-l.done:
			if conn != nil {
				conn.Close()
			}
			return
		}
		if E.IsClosed(err) {
			return
		}
	}
}

func (l *mergedListener) Accept() (net.Conn, error) {
	select {
	case a := <-l.accepted:
		return a.conn, a.err
	case conn := <-l.server.streams:
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *mergedListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return E.Errors(l.Listener.Close(), l.server.Close())
}

// Client is the client's end of the connections to one server.
type Client struct {
	password string
	ctx      context.Context // a connection ends with it, if not before
	// Packets opens a UDP socket to the server, and TCP a connection without mending.
	Packets func(ctx context.Context) (net.PacketConn, net.Addr, error)
	TCP     func(ctx context.Context) (net.Conn, error)

	access  sync.Mutex
	conn    *link
	dialing chan struct{}
	err     error
	away    time.Time // UDP did not get through until then
}

func NewClient(ctx context.Context, password string) *Client {
	return &Client{ctx: ctx, password: password}
}

// link is a QUIC connection with the count of its streams. Client.access guards it.
type link struct {
	*quic.Conn
	streams int
	idle    *time.Timer
}

func (c *Client) newLink(conn *quic.Conn) *link {
	l := &link{Conn: conn}
	l.idle = time.AfterFunc(idleTimeout, func() {
		c.access.Lock()
		defer c.access.Unlock()
		if l.streams == 0 {
			l.CloseWithError(0, "")
		}
	})
	context.AfterFunc(conn.Context(), func() { l.idle.Stop() })
	return l
}

// holdLocked counts a stream that is about to be opened. The returned function takes it back, once.
func (c *Client) holdLocked(l *link) func() {
	l.streams++
	l.idle.Stop()
	return sync.OnceFunc(func() {
		c.access.Lock()
		defer c.access.Unlock()
		l.streams--
		if l.streams == 0 && l.Context().Err() == nil {
			l.idle.Reset(idleTimeout)
		}
	})
}

func (c *Client) alive() *link {
	if c.conn != nil && c.conn.Context().Err() == nil && !quicsilence.Leave(c.conn.Conn) {
		return c.conn
	}
	return nil
}

// connect gives the QUIC connection that all share, made when there is none. It is held for a stream until the
// returned function is called.
func (c *Client) connect(ctx context.Context) (*quic.Conn, func(), error) {
	c.access.Lock()
	if l := c.alive(); l != nil {
		defer c.access.Unlock()
		return l.Conn, c.holdLocked(l), nil
	}
	dialing := c.dialing
	if dialing == nil {
		dialing = make(chan struct{})
		c.dialing = dialing
		go func() {
			ctx, cancel := context.WithTimeout(c.ctx, quicConfig.HandshakeIdleTimeout)
			defer cancel()
			conn, err := c.dial(ctx)
			c.access.Lock()
			defer c.access.Unlock()
			c.conn, c.err, c.dialing = nil, err, nil
			if err == nil {
				c.conn = c.newLink(conn)
			} else {
				c.away = time.Now().Add(forgetAway)
			}
			close(dialing)
		}()
	}
	c.access.Unlock()
	select {
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	case <-dialing:
	}
	c.access.Lock()
	defer c.access.Unlock()
	if l := c.alive(); l != nil {
		return l.Conn, c.holdLocked(l), nil
	}
	err := c.err
	if err == nil { // it was made, and ended before this one could use it
		err = net.ErrClosed
	}
	return nil, nil, E.Cause(err, "mend")
}

func (c *Client) dial(ctx context.Context) (*quic.Conn, error) {
	packets, to, err := c.Packets(ctx)
	if err != nil {
		return nil, err
	}
	mended, err := mend.NewConn(packets, c.password, false, 0)
	if err != nil {
		packets.Close()
		return nil, err
	}
	transport := &quic.Transport{Conn: mended.Channel(streamChannel)}
	conn, err := transport.Dial(ctx, to, &tls.Config{InsecureSkipVerify: true, ServerName: protocol, NextProtos: []string{protocol}, MinVersion: tls.VersionTLS13}, quicConfig)
	if err != nil {
		transport.Close()
		mended.Close()
		return nil, err
	}
	quicbbr.Use(conn)
	stop := context.AfterFunc(c.ctx, func() { conn.CloseWithError(0, "") })
	context.AfterFunc(conn.Context(), func() {
		stop()
		transport.Close()
		mended.Close()
	})
	return conn, nil
}

func (c *Client) stream(ctx context.Context) (net.Conn, error) {
	conn, release, err := c.connect(ctx)
	if err != nil {
		return nil, err
	}
	opened, err := conn.OpenStream()
	if err != nil {
		release()
		return nil, baderror.WrapQUIC(err)
	}
	if _, err = opened.Write([]byte{hello}); err != nil {
		release()
		return nil, baderror.WrapQUIC(err)
	}
	return &stream{opened, conn, release}, nil
}

// DialTCP opens a connection of a proxy: a stream, or a TCP connection where UDP does not get through.
func (c *Client) DialTCP(ctx context.Context) (net.Conn, error) {
	c.access.Lock()
	away := c.alive() == nil && time.Now().Before(c.away)
	c.access.Unlock()
	if away {
		return c.TCP(ctx)
	}
	type result struct {
		conn net.Conn
		err  error
	}
	results := make(chan result, 2)
	go func() {
		conn, err := c.stream(ctx)
		results <- result{conn, err}
	}()
	timer := time.NewTimer(headStart)
	defer timer.Stop()
	pending, overTCP := 1, false
	startTCP := func() {
		if !overTCP {
			overTCP = true
			pending++
			go func() {
				conn, err := c.TCP(ctx)
				results <- result{conn, err}
			}()
		}
	}
	closeLate := func(pending int) { // what comes when nobody waits for it any more
		for ; pending > 0; pending-- {
			if late := <-results; late.conn != nil {
				late.conn.Close()
			}
		}
	}
	var errors []error
	for {
		select {
		case <-timer.C:
			startTCP()
		case r := <-results:
			pending--
			if r.err == nil {
				go closeLate(pending)
				return r.conn, nil
			}
			errors = append(errors, r.err)
			startTCP()
			if pending == 0 {
				return nil, E.Errors(errors...)
			}
		case <-ctx.Done():
			go closeLate(pending)
			return nil, ctx.Err()
		}
	}
}

// Close ends the QUIC connection, with its streams.
func (c *Client) Close() error {
	c.access.Lock()
	defer c.access.Unlock()
	if c.conn != nil {
		return c.conn.CloseWithError(0, "")
	}
	return nil
}
