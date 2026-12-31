//go:build unix || windows

// Ported from patterniha/Xray-core's "Decoy222" dialMode
// (https://github.com/patterniha/Xray-core, transport/internet/dialmode_embed.go at 0ede5d30e090,
// Mozilla Public License 2.0). Changes: the logs go through sing-box's logger, no counters.

package decoy222

import (
	"bytes"
	"context"
	"net"
	"sync"
	"syscall"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	// the highest TTL that embed tries, how long a search may take, and the pause after one that
	// found nothing
	embedMost   = 8
	embedSearch = 10 * time.Second
	embedPause  = 30 * time.Second
)

// embedTTL is the TTL that embed uses for one server from one local IP. The part in front of the
// decoy has to die before the firewall, but some lines let nothing through after bytes that they
// did not see. It is 1, or what the last search found from there, until a connection gets no
// answer: then that one searches.
type embedTTL struct {
	key    [2]string  // the local and the server IP
	access sync.Mutex // held during a search
	ttl    int32
	found  time.Time // when the last search found ttl
	next   time.Time // no search before
}

var (
	embedTTLs  sync.Map // by key, only of servers that once gave no answer
	embedFound sync.Map // the TTL of the last search, by local IP
)

func embedTTLFor(conn net.Conn) *embedTTL {
	from, _, _ := net.SplitHostPort(conn.LocalAddr().String())
	server, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	e := &embedTTL{key: [2]string{from, server}, ttl: 1}
	if known, ok := embedTTLs.Load(e.key); ok {
		return known.(*embedTTL)
	}
	if found, ok := embedFound.Load(from); ok {
		e.ttl = found.(int32)
	}
	return e
}

// inUse waits for a search that is running.
func (e *embedTTL) inUse() int32 {
	e.access.Lock()
	defer e.access.Unlock()
	return e.ttl
}

// after returns the TTL for a new try when the ClientHello sent at that time got no answer: what
// another connection found since then, or what search finds now, or 0.
func (e *embedTTL) after(sent time.Time, search func(inUse int32) int32) int32 {
	known, _ := embedTTLs.LoadOrStore(e.key, e)
	e = known.(*embedTTL)
	e.access.Lock()
	defer e.access.Unlock()
	if e.found.After(sent) {
		return e.ttl
	}
	if time.Now().Before(e.next) {
		return 0
	}
	ttl := search(e.ttl)
	if ttl > 0 {
		e.ttl, e.found = ttl, time.Now()
		embedFound.Store(e.key[0], ttl)
	} else {
		e.next = time.Now().Add(embedPause)
	}
	return ttl
}

// embedConn sends the first ClientHello in two parts: up to the decoy that the TLS client
// put inside it with a low TTL, so it dies on the way and the decoy leads until the kernel
// retransmits that part.
type embedConn struct {
	net.Conn
	ctx           context.Context
	name          string
	decoy         []byte
	ttl           int
	auto          *embedTTL // nil when the dialMode has a TTL
	redial        func(ctx context.Context) (net.Conn, error)
	hello         []byte          // the ClientHello while the server has not answered, only with auto
	sent          time.Time       // when it was sent
	open          context.Context // until Close
	stop          context.CancelFunc
	access        sync.Mutex // Conn is replaced only under it
	ipv6          bool
	strict        bool
	helloSent     bool
	handshakeDone bool
}

// NewEmbedConn is the connection of an embed decoy: its TLS client finds it with EmbedTarget. redial
// makes another connection to the same server, for a server that does not answer.
func NewEmbedConn(ctx context.Context, conn net.Conn, opt *Option, redial func(ctx context.Context) (net.Conn, error)) (net.Conn, error) {
	tcpConn, isTCP := socketOf(conn)
	if !isTCP {
		return nil, E.New("Decoy222 needs the TCP connection itself")
	}
	addr, isTCP := tcpConn.RemoteAddr().(*net.TCPAddr)
	if !isTCP {
		return nil, E.New("Decoy222: the connection is closed")
	}
	c := &embedConn{Conn: conn, ctx: ctx, name: opt.EmbedName(), ttl: opt.EmbedTTL(), redial: redial, ipv6: addr.IP.To4() == nil, strict: opt.strict}
	c.open, c.stop = context.WithCancel(context.WithoutCancel(ctx))
	if opt.drop.kind == dropAuto {
		c.auto = embedTTLFor(conn)
	}
	return c, nil
}

func (c *embedConn) Close() error {
	c.stop()
	c.access.Lock()
	defer c.access.Unlock()
	return c.Conn.Close()
}

func (c *embedConn) DecoyName() string { return c.name }

func (c *embedConn) SetDecoy(hello []byte) { c.decoy = hello }

func (c *embedConn) RawConn() net.Conn { return c.Conn }

func (c *embedConn) Splice() bool { return true }

func (c *embedConn) SyscallConn() (syscall.RawConn, error) {
	if sc, ok := c.Conn.(syscall.Conn); ok {
		return sc.SyscallConn()
	}
	return nil, E.New("no socket")
}

func (c *embedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.hello == nil || n == 0 && err == nil {
		return n, err
	}
	hello := c.hello
	c.hello = nil
	if fromServer(p[:n]) || !c.again(hello) {
		return n, err
	}
	return c.Conn.Read(p)
}

// again sends the ClientHello on a new connection, which takes the place of the one that got no
// answer.
func (c *embedConn) again(hello []byte) bool {
	if c.open.Err() != nil && time.Since(c.sent) < time.Second {
		return false // this side closed it at once, that tells nothing
	}
	auto, sent := c.auto, c.sent
	ttl := c.wait(func() int32 {
		return auto.after(sent, func(inUse int32) int32 { return c.search(hello, inUse) })
	})
	if ttl == 0 {
		return false
	}
	conn, err := c.redial(c.open)
	if err != nil {
		return false
	}
	c.access.Lock()
	if c.open.Err() != nil {
		c.access.Unlock()
		conn.Close()
		return false
	}
	c.Conn.Close()
	c.Conn = conn
	c.access.Unlock()
	c.auto, c.ttl, c.helloSent = nil, int(ttl), false
	_, err = c.Write(hello)
	return err == nil
}

// wait returns what f returns, or 0 when this side closes c before. Then f goes on for the next
// connections.
func (c *embedConn) wait(f func() int32) int32 {
	result := make(chan int32, 1)
	go func() { result <- f() }()
	select {
	case ttl := <-result:
		return ttl
	case <-c.open.Done():
		return 0
	}
}

// fromServer tells whether b starts with a TLS handshake or alert record, a block page does not.
func fromServer(b []byte) bool { return len(b) > 0 && (b[0] == 0x16 || b[0] == 0x15) }

// search sends the ClientHello p on new connections with one TTL after another, the one in use
// first, and returns the first that gets an answer, or 0.
func (c *embedConn) search(p []byte, inUse int32) int32 {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.ctx), embedSearch)
	defer cancel()
	answered := make(chan int32, embedMost)
	for ttl := range int32(embedMost + 1) {
		if ttl == 0 {
			ttl = inUse
		} else if ttl == inUse {
			continue
		}
		start := time.Now()
		conn, err := c.redial(ctx)
		if err != nil {
			break
		}
		go func() {
			if c.try(ctx, conn, p, int(ttl)) {
				answered <- ttl
			}
		}()
		select {
		case found := <-answered:
			logInfo(c.ctx, "Decoy222 embed: ", c.RemoteAddr(), " answers with ttl ", found)
			return found
		case <-time.After(min(time.Second, max(300*time.Millisecond, 4*time.Since(start)))):
		}
	}
	logInfo(c.ctx, "Decoy222 embed: ", c.RemoteAddr(), " does not answer with any ttl up to ", embedMost)
	return 0
}

// try tells whether the server answers the ClientHello p on conn.
func (c *embedConn) try(ctx context.Context, conn net.Conn, p []byte, ttl int) bool {
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	if tcp, ok := socketOf(conn); ok {
		_ = tcp.SetLinger(0) // reset, nothing is sent again
	}
	if _, err := (&embedConn{Conn: conn, ctx: ctx, decoy: c.decoy, ttl: ttl, ipv6: c.ipv6, strict: true}).Write(p); err != nil {
		return false
	}
	answer := make([]byte, 1)
	n, _ := conn.Read(answer)
	return fromServer(answer[:n])
}

func (c *embedConn) Write(p []byte) (int, error) {
	if c.handshakeDone {
		return c.Conn.Write(p)
	}
	n := len(p)
	if split := SplitName(p); split != nil {
		p = split
	} else {
		c.handshakeDone = n > 0 && p[0] == 0x17
	}
	if c.helloSent || n == 0 {
		return c.write(p, n)
	}
	c.helloSent = true
	at := bytes.Index(p, c.decoy)
	if at <= 0 {
		return c.withoutDecoy(p, n, "no decoy in the first write (not TLS, or no uTLS fingerprint?)")
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return c.withoutDecoy(p, n, err.Error())
	}
	if c.auto != nil {
		if c.ttl = int(c.wait(c.auto.inUse)); c.ttl == 0 {
			return 0, net.ErrClosed
		}
	}
	defaultTTL, err := getSocketTTL(raw, c.ipv6)
	if err == nil {
		err = setSocketTTL(raw, c.ipv6, c.ttl)
	}
	if err != nil {
		return c.withoutDecoy(p, n, "can't set the TTL: "+err.Error())
	}
	if c.auto != nil {
		c.hello, c.sent = bytes.Clone(p), time.Now()
	}
	if c.redial != nil { // else this is a try
		c.access.Lock()
		c.Conn = watch(c.ctx, c.Conn, raw)
		c.access.Unlock()
	}
	_, err = c.Conn.Write(p[:at])
	if err == nil && !waitWritten(raw) {
		logWarning(c.ctx, "Decoy222 embed: low TTL part not sent within 1ms")
	}
	if rerr := setSocketTTL(raw, c.ipv6, defaultTTL); rerr != nil && err == nil {
		err = E.Cause(rerr, "Decoy222 embed: can't restore the TTL")
	}
	if err != nil {
		return 0, err
	}
	if _, err := c.Conn.Write(p[at:]); err != nil {
		return 0, err
	}
	logInfo(c.ctx, "Decoy222 embed: sent to ", c.RemoteAddr(), " with ttl ", c.ttl)
	return n, nil
}

func (c *embedConn) withoutDecoy(p []byte, n int, why string) (int, error) {
	c.handshakeDone = true
	if c.strict {
		return 0, E.New("Decoy222 embed: ", why)
	}
	logWarning(c.ctx, "Decoy222 embed: ", why, ", sent without a decoy to ", c.RemoteAddr())
	return c.write(p, n)
}

func (c *embedConn) write(p []byte, n int) (int, error) {
	if _, err := c.Conn.Write(p); err != nil {
		return 0, err
	}
	return n, nil
}
