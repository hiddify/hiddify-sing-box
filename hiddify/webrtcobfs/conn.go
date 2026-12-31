// Package webrtcobfs makes a UDP flow look like a WebRTC call, for Hysteria2's obfs "webrtc" and as the finalmask
// "webrtc": a STUN request with a password, which a server that does not know it leaves unanswered, a DTLS 1.2
// handshake as a browser's, and then SRTP packets of a VP8 video and an Opus voice, whose content is the
// packets inside. A packet above 640 bytes goes in several, as some mobile networks drop larger ones of a
// call.
//
// The format is that of Aetheria (github.com/nxvr443/Aetheria) and of mihomo's obfs "webrtc". Left out of theirs:
// the packets of an idle call, 50 a second, which cost a phone its battery and 15 MB an hour; and the move of a
// session to where a STUN request comes from, as whoever recorded one can send it again.
package webrtcobfs

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	packetSize  = 2048
	maxSessions = 4096
	// how long a server keeps a client that sends nothing, and one that did not end its handshake
	sessionIdle, handshakeIdle = 3 * time.Minute, 15 * time.Second
	handshakeTimeout           = 6 * time.Second
	leastResend                = 300 * time.Millisecond
)

var packets = sync.Pool{New: func() any { return new([packetSize]byte) }}

func isRTP(packet []byte) bool {
	// not RTCP, whose types look like the payload types 72 to 78
	return len(packet) > rtpHeaderLen && packet[0]&0xC0 == 0x80 && (packet[1]&0x7F < 72 || packet[1]&0x7F > 78)
}

func writeMedia(conn net.PacketConn, addr net.Addr, p []byte, media *rtpState, tx *srtpContext) error {
	out := packets.Get().(*[packetSize]byte)
	defer packets.Put(out)
	now := time.Now()
	write := func(piece []byte, again bool, meta *[2]byte) error {
		n := wrapRTP(out[:], piece, media, now, false, again, meta, tx)
		if n <= 0 {
			return E.New("webrtc: a packet of ", len(p), " bytes is too long")
		}
		_, err := conn.WriteTo(out[:n], addr)
		return err
	}
	pieces := splitRTPPayload(p, maxRTPFragPayload)
	if pieces == nil {
		return write(p, false, nil)
	}
	id := uint8(atomic.AddUint32(&media.fragSeq, 1))
	for i, piece := range pieces {
		if err := write(piece, i > 0, &[2]byte{id, uint8(i<<4 | len(pieces))}); err != nil {
			return err
		}
	}
	return nil
}

// Client is the client's side of one flow to one server. The first write makes the connection.
type Client struct {
	net.PacketConn
	secret string
	media  rtpState
	keys   atomic.Pointer[srtpKeyPair]

	handshaking sync.Mutex
	reading     chan struct{} // held by who reads the socket
	buffer      [packetSize]byte
	handshake   chan []byte // of the STUN and DTLS packets that ReadFrom got
	closed      chan struct{}
	closeOnce   sync.Once

	deadlineAccess sync.Mutex
	deadline       time.Time // what the user of the connection set
}

func NewClient(conn net.PacketConn, password string) *Client {
	c := &Client{
		PacketConn: conn,
		secret:     DeriveSTUNSecret(password),
		reading:    make(chan struct{}, 1),
		handshake:  make(chan []byte, 16),
		closed:     make(chan struct{}),
	}
	c.media.init()
	return c
}

func (c *Client) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}

func (c *Client) SetReadDeadline(t time.Time) error {
	c.deadlineAccess.Lock()
	defer c.deadlineAccess.Unlock()
	c.deadline = t
	return c.PacketConn.SetReadDeadline(t)
}

// read gives the next packet of the handshake until end, from ReadFrom when that is reading.
func (c *Client) read(end time.Time) (packet []byte, err error) {
	timer := time.NewTimer(time.Until(end))
	defer timer.Stop()
	for {
		select {
		case packet = <-c.handshake:
			return packet, nil
		default:
		}
		select {
		case packet = <-c.handshake:
			return packet, nil
		case <-timer.C:
			return nil, os.ErrDeadlineExceeded
		case <-c.closed:
			return nil, net.ErrClosed
		case c.reading <- struct{}{}:
		}
		c.deadlineAccess.Lock()
		if c.deadline.IsZero() || end.Before(c.deadline) {
			c.PacketConn.SetReadDeadline(end)
		}
		c.deadlineAccess.Unlock()
		n, _, err := c.PacketConn.ReadFrom(c.buffer[:])
		packet = append([]byte(nil), c.buffer[:max(n, 0)]...)
		c.deadlineAccess.Lock()
		c.PacketConn.SetReadDeadline(c.deadline)
		c.deadlineAccess.Unlock()
		<-c.reading
		if err != nil && !E.IsTimeout(err) {
			return nil, err
		}
		if err == nil && (isSTUNPacket(packet) || isDTLSRecord(packet)) {
			return packet, nil
		}
		if err != nil {
			// with the user's own deadline in the past this does not turn in circles
			select {
			case <-timer.C:
				return nil, os.ErrDeadlineExceeded
			case <-c.closed:
				return nil, net.ErrClosed
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
}

func (c *Client) connect(addr net.Addr) (*srtpKeyPair, error) {
	c.handshaking.Lock()
	defer c.handshaking.Unlock()
	if keys := c.keys.Load(); keys != nil {
		return keys, nil
	}
	rtt, err := c.ask(addr)
	if err != nil {
		return nil, err
	}
	// a browser takes a moment too
	var random [1]byte
	_, _ = rand.Read(random[:])
	select {
	case <-time.After(time.Duration(95+int(random[0])%116) * time.Millisecond):
	case <-c.closed:
		return nil, net.ErrClosed
	}
	handshake := newClientHandshake()
	next := handshake.resend()
	wait := max(leastResend, 2*rtt)
	var lastErr error
	for end := time.Now().Add(handshakeTimeout); time.Now().Before(end); wait = min(2*wait, 2*time.Second) {
		if _, err = c.PacketConn.WriteTo(next, addr); err != nil {
			return nil, err
		}
		for resend := time.Now().Add(wait); ; {
			packet, err := c.read(resend)
			if E.IsTimeout(err) {
				next = handshake.resend()
				break
			}
			if err != nil {
				return nil, err
			}
			if !isDTLSRecord(packet) {
				continue
			}
			answer, err := handshake.handle(packet)
			if err != nil {
				lastErr = err
			}
			if handshake.keys != nil {
				c.keys.Store(handshake.keys)
				return handshake.keys, nil
			}
			if answer != nil {
				next, wait = answer, max(leastResend, 2*rtt)/2 // the loop doubles it
				break
			}
		}
	}
	if lastErr != nil {
		return nil, E.Cause(lastErr, "webrtc: DTLS handshake")
	}
	return nil, E.New("webrtc: no answer to the DTLS handshake")
}

// ask sends the STUN request until the server answers, and returns how long that took.
func (c *Client) ask(addr net.Addr) (time.Duration, error) {
	var random [16]byte
	_, _ = rand.Read(random[:])
	user := hex.EncodeToString(random[:4]) + ":" + hex.EncodeToString(random[4:8])
	request, id := buildSTUNBindingRequest(user, c.secret, 2130706431, binary.BigEndian.Uint64(random[8:]))
	start := time.Now()
	for _, wait := range []time.Duration{leastResend, leastResend, 2 * leastResend, 2 * leastResend, 4 * leastResend, 4 * leastResend} {
		if _, err := c.PacketConn.WriteTo(request, addr); err != nil {
			return 0, err
		}
		for resend := time.Now().Add(wait); ; {
			packet, err := c.read(resend)
			if E.IsTimeout(err) {
				break
			}
			if err != nil {
				return 0, err
			}
			if !isSTUNPacket(packet) {
				continue
			}
			answer, err := parseSTUN(packet)
			if err == nil && answer.msgType == stunTypeBindingResponse && answer.txID == id && answer.verifyIntegrity(c.secret) {
				return time.Since(start), nil
			}
		}
	}
	return 0, E.New("webrtc: the server does not answer: it has no webrtc obfs or another password, or is blocked")
}

func (c *Client) WriteTo(p []byte, addr net.Addr) (int, error) {
	keys := c.keys.Load()
	if keys == nil {
		var err error
		if keys, err = c.connect(addr); err != nil {
			return 0, err
		}
	}
	if err := writeMedia(c.PacketConn, addr, p, &c.media, keys.tx); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *Client) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case c.reading <- struct{}{}:
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
	defer func() { <-c.reading }()
	for {
		n, addr, err := c.PacketConn.ReadFrom(c.buffer[:])
		if err != nil {
			return 0, addr, err
		}
		packet := c.buffer[:n]
		keys := c.keys.Load()
		switch {
		case keys == nil && (isSTUNPacket(packet) || isDTLSRecord(packet)):
			select {
			case c.handshake <- append([]byte(nil), packet...):
			default:
			}
		case keys != nil && isRTP(packet):
			if n, _ = unwrapRTP(p, packet, keys.rx, &c.media.fragReasm, time.Now().UnixNano()); n > 0 {
				return n, addr, nil
			}
		}
	}
}

func (c *Client) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.PacketConn.Close()
}

// Server is the server's side for all clients of a socket. It answers nobody who does not know a password.
type Server struct {
	net.PacketConn
	secret       string
	cookieSecret [32]byte
	reading      sync.Mutex
	buffer       [packetSize]byte
	sessions     sync.Map // *session by the address of the client
	count        atomic.Int64
	closed       chan struct{}
	closeOnce    sync.Once
}

type session struct {
	media     rtpState
	handshake serverHandshake // of ReadFrom only
	keys      atomic.Pointer[srtpKeyPair]
	seen      atomic.Int64
}

func NewServer(conn net.PacketConn, password string) *Server {
	s := &Server{PacketConn: conn, secret: DeriveSTUNSecret(password), closed: make(chan struct{})}
	_, _ = rand.Read(s.cookieSecret[:])
	go s.loopForget()
	return s
}

func (s *Server) loopForget() {
	ticker := time.NewTicker(handshakeIdle)
	defer ticker.Stop()
	for {
		select {
		case <-s.closed:
			return
		case now := <-ticker.C:
			s.forget(now)
		}
	}
}

func (s *Server) forget(now time.Time) {
	s.sessions.Range(func(key, value any) bool {
		idle := sessionIdle
		if value.(*session).keys.Load() == nil {
			idle = handshakeIdle
		}
		if now.UnixNano()-value.(*session).seen.Load() > int64(idle) {
			s.sessions.Delete(key)
			s.count.Add(-1)
		}
		return true
	})
}

func (s *Server) session(key string) *session {
	value, _ := s.sessions.Load(key)
	known, _ := value.(*session)
	return known
}

func (s *Server) ReadFrom(p []byte) (int, net.Addr, error) {
	s.reading.Lock()
	defer s.reading.Unlock()
	for {
		n, addr, err := s.PacketConn.ReadFrom(s.buffer[:])
		if err != nil {
			return 0, addr, err
		}
		packet, now := s.buffer[:n], time.Now().UnixNano()
		if isSTUNPacket(packet) {
			s.answer(packet, addr, now)
			continue
		}
		client := s.session(addr.String())
		if client == nil {
			continue
		}
		switch {
		case isDTLSRecord(packet):
			// a packet that is none of the handshake changes nothing
			answer, _ := client.handshake.handle(addr.String(), packet)
			if keys := client.handshake.keys; keys != nil && keys != client.keys.Load() {
				if client.keys.Load() != nil {
					// The client connected again from the same port. Its new keys go with new packet numbers: a
					// packet has only the lower half of its number, and the client takes the upper one for 0.
					client = &session{handshake: client.handshake}
					client.media.init()
					client.seen.Store(now)
					s.sessions.Store(addr.String(), client)
				}
				client.keys.Store(keys)
			}
			if answer != nil {
				client.seen.Store(now)
				_, _ = s.PacketConn.WriteTo(answer, addr)
			}
		case isRTP(packet):
			keys := client.keys.Load()
			if keys == nil {
				continue
			}
			n, authentic := unwrapRTP(p, packet, keys.rx, &client.media.fragReasm, now)
			if authentic {
				client.seen.Store(now)
			}
			if n > 0 {
				return n, addr, nil
			}
		}
	}
}

// answer answers a STUN request with the password, after which the client may start its handshake.
func (s *Server) answer(packet []byte, addr net.Addr, now int64) {
	request, err := parseSTUN(packet)
	if err != nil || request.msgType != stunTypeBindingRequest || !request.verifyIntegrity(s.secret) {
		return
	}
	source := M.SocksaddrFromNet(addr).Unwrap()
	if !source.IsIP() {
		return
	}
	if s.session(addr.String()) == nil {
		if s.count.Load() >= maxSessions {
			return
		}
		client := &session{handshake: serverHandshake{cookieSecret: s.cookieSecret}}
		client.media.init()
		client.seen.Store(now)
		s.sessions.Store(addr.String(), client)
		s.count.Add(1)
	}
	_, _ = s.PacketConn.WriteTo(buildSTUNBindingResponse(request.txID, source.UDPAddr(), s.secret), addr)
}

func (s *Server) WriteTo(p []byte, addr net.Addr) (int, error) {
	client := s.session(addr.String())
	if client == nil {
		return len(p), nil // gone, as a packet that is lost
	}
	keys := client.keys.Load()
	if keys == nil {
		return len(p), nil
	}
	if err := writeMedia(s.PacketConn, addr, p, &client.media, keys.tx); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *Server) Close() error {
	s.closeOnce.Do(func() { close(s.closed) })
	return s.PacketConn.Close()
}
