//go:build unix || windows

// Ported from patterniha/Xray-core's "Decoy222" dialMode
// (https://github.com/patterniha/Xray-core, transport/internet/dialmode_embed.go at abed16e3d026,
// Mozilla Public License 2.0). Changes: the logs go through sing-box's logger, no counters.

package decoy222

import (
	"bytes"
	"context"
	"net"
	"syscall"

	E "github.com/sagernet/sing/common/exceptions"
)

// embedConn sends the first ClientHello in two parts: up to the decoy that the TLS client put
// inside it with a low TTL, so it dies on the way and the decoy leads until the kernel retransmits
// that part.
type embedConn struct {
	net.Conn
	ctx           context.Context
	raw           syscall.RawConn
	name          string
	decoy         []byte
	ttl           int
	ipv6          bool
	strict        bool
	helloSent     bool
	handshakeDone bool
}

// NewEmbedConn is the connection of an embed decoy: its TLS client finds it with EmbedTarget.
func NewEmbedConn(ctx context.Context, conn net.Conn, opt *Option) (net.Conn, error) {
	tcpConn, isTCP := socketOf(conn)
	if !isTCP {
		return nil, E.New("Decoy222 needs the TCP connection itself")
	}
	addr, isTCP := tcpConn.RemoteAddr().(*net.TCPAddr)
	if !isTCP {
		return nil, E.New("Decoy222: the connection is closed")
	}
	raw, err := tcpConn.SyscallConn()
	if err != nil {
		return nil, err
	}
	return &embedConn{Conn: conn, ctx: ctx, raw: raw, name: opt.EmbedName(), ttl: opt.EmbedTTL(), ipv6: addr.IP.To4() == nil, strict: opt.strict}, nil
}

func (c *embedConn) DecoyName() string { return c.name }

func (c *embedConn) SetDecoy(hello []byte) { c.decoy = hello }

func (c *embedConn) RawConn() net.Conn { return c.Conn }

func (c *embedConn) Splice() bool { return true }

func (c *embedConn) SyscallConn() (syscall.RawConn, error) { return c.raw, nil }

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
	defaultTTL, err := getSocketTTL(c.raw, c.ipv6)
	if err == nil {
		err = setSocketTTL(c.raw, c.ipv6, c.ttl)
	}
	if err != nil {
		return c.withoutDecoy(p, n, "can't set the TTL: "+err.Error())
	}
	closeSilent(c.ctx, c.Conn, c.raw)
	_, err = c.Conn.Write(p[:at])
	if err == nil && !waitWritten(c.raw) {
		logWarning(c.ctx, "Decoy222 embed: low TTL part not sent within 1ms")
	}
	if rerr := setSocketTTL(c.raw, c.ipv6, defaultTTL); rerr != nil && err == nil {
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
