// Package ghost hides the server name of a TLS connection from a filter on the way, as the method
// "ghost" of sniSpoof in GFW-knocker's Xray-core does. The ClientHello begins with an extension of an
// unknown type that has an allowed server name inside. Five more bytes go out in front of that name as
// TCP urgent data, which the server drops. A filter that takes them for data of the connection sees that
// extension end early, reads the allowed name as the server name and all the rest as padding; the
// server gets a usual ClientHello, and ignores the extension it does not know.
//
// It needs no root and no low TTL, only the socket itself and a TLS client that has a uTLS fingerprint.
//
// Ported from https://github.com/GFW-knocker/Xray-core (transport/internet/tls/spoof.go and
// spoof_ghost*.go at 11ef8ddf0a6f, Mozilla Public License 2.0). Changes: it is a connection of the final
// mask, the logs go through sing-box's logger, and a first write that no TLS client prepared is
// handled as one that can not be hidden.
package ghost

import (
	"context"
	"math/rand/v2"
	"net"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/hiddify/decoy222"
	E "github.com/sagernet/sing/common/exceptions"

	utls "github.com/metacubex/utls"
)

// Options are the settings of the connections to one server.
type Options struct {
	// Names are the allowed server names; each connection shows one of them.
	Names []string
	// Strict closes a connection that can not be hidden, in place of sending its real server name.
	Strict bool
	// DelayMin and DelayMax are the pause between the parts of the ClientHello.
	DelayMin, DelayMax time.Duration
}

// Conn sends the first ClientHello of its TLS client in the ghost way. All other writes go straight to
// the socket.
type Conn struct {
	net.Conn
	ctx     context.Context
	raw     syscall.RawConn
	options Options
	name    string
	plan    *helloPlan // how to send the ClientHello, once Prepare made it
	sent    bool       // the first write is over
}

// NewConn is conn, which has to be a socket (see decoy222.OwnSocket), with options.
func NewConn(ctx context.Context, conn net.Conn, options Options) (*Conn, error) {
	tcpConn, isTCP := decoy222.Socket(conn)
	if !isTCP {
		return nil, E.New("ghost: needs the TCP connection itself")
	}
	raw, err := tcpConn.SyscallConn()
	if err != nil {
		return nil, err
	}
	return &Conn{Conn: conn, ctx: ctx, raw: raw, options: options, name: options.Names[rand.IntN(len(options.Names))]}, nil
}

// Find returns the ghost connection a TLS client on conn writes to, nil without one.
func Find(conn net.Conn) *Conn {
	ghost, _ := decoy222.FindLayer[*Conn](conn)
	return ghost
}

// RawConn and Splice let Xray's code reach the socket, which gets everything after the ClientHello.
func (c *Conn) RawConn() net.Conn { return c.Conn }

func (c *Conn) Splice() bool { return true }

func (c *Conn) SyscallConn() (syscall.RawConn, error) { return c.raw, nil }

// Prepare shapes the ClientHello of client, whose handshake has not begun.
func (c *Conn) Prepare(client *utls.UConn) error {
	if c.plan != nil || c.sent {
		return nil
	}
	if err := client.BuildHandshakeState(); err != nil {
		return err
	}
	extensions := client.Extensions
	plan, err := planHello(client, c.name)
	if err != nil {
		client.Extensions = extensions // the handshake builds the ClientHello again
		c.sent = true
		return c.unhidden(err)
	}
	c.plan = plan
	return nil
}

func (c *Conn) unhidden(why error) error {
	if c.options.Strict {
		return E.Cause(why, "ghost: strict, not connecting to ", c.RemoteAddr())
	}
	decoy222.LoggerOf(c.ctx).WarnContext(c.ctx, "ghost: the real server name is sent to ", c.RemoteAddr(), ": ", why)
	return nil
}

func (c *Conn) Write(p []byte) (int, error) {
	if c.sent || len(p) == 0 {
		return c.Conn.Write(p)
	}
	c.sent = true
	plan := c.plan
	c.plan = nil
	var why error
	switch {
	case plan == nil:
		why = E.New("not from a TLS client with a uTLS fingerprint")
	case !plan.matches(p):
		why = E.New("the first write is not the ClientHello, a mask or fragment above changed it?")
	default:
		fresh, err := c.send(p, plan)
		if err == nil {
			decoy222.LoggerOf(c.ctx).InfoContext(c.ctx, "ghost: showed ", c.name, " to ", c.RemoteAddr())
			return len(p), nil
		}
		if !fresh {
			return 0, E.Cause(err, "ghost: send to ", c.RemoteAddr())
		}
		why = err
	}
	if err := c.unhidden(why); err != nil {
		return 0, err
	}
	return c.Conn.Write(p)
}

// send sends the ClientHello record p by plan. fresh is true if nothing was sent when it fails.
func (c *Conn) send(p []byte, plan *helloPlan) (fresh bool, err error) {
	// the last byte of an urgent write is the urgent one: head goes out with the first of the five
	head := append(append(make([]byte, 0, plan.at+1), p[:plan.at]...), plan.urgent[0])
	if n, err := sendUrgent(c.raw, head); err != nil {
		return n == 0, err
	}
	// one at a time: a socket has one urgent byte, and one that is replaced becomes data
	for _, b := range plan.urgent[1:] {
		c.pause()
		if _, err := sendUrgent(c.raw, []byte{b}); err != nil {
			return false, err
		}
	}
	tail := len(p) - urgentCount
	for _, part := range [][]byte{p[plan.at:tail], p[tail:]} {
		c.pause()
		if _, err := c.Conn.Write(part); err != nil {
			return false, err
		}
	}
	return false, nil
}

func (c *Conn) pause() {
	delay := c.options.DelayMin
	if spread := c.options.DelayMax - c.options.DelayMin; spread > 0 {
		delay += rand.N(spread + 1)
	}
	time.Sleep(delay) // a handshake that is given up closes the socket, so the next write fails
}
