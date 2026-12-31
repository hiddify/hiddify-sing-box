// Package decoy222 hides the server name of a TLS connection from a filter on the way, as the
// "Decoy222" dialMode of patterniha's Xray-core does: the first bytes of the ClientHello leave the
// socket first as a decoy that names an allowed site and is dropped before the server; the server
// then reports them missing, and the kernel sends the real ones in their place. It needs no root.
//
// The kernel decoys work on Linux, Android and Windows. The "embed" method works everywhere: the
// decoy is inside the real ClientHello, as an extension the server ignores, and what is before it is
// the part that is lost first.
package decoy222

import (
	"context"
	"net"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

// Syntax is the form of what Parse takes, the part of a dialMode after "Decoy222.".
const Syntax = "[strict.][transmitfile.][hello|swap|hex|get|post|embed.][1..255|ipopt|md5.]<name or hex>"

// ForPlatform is o as this system can send it: where a kernel decoy can not be sent (Apple's
// systems), the decoy of the same name is embedded in the ClientHello. That is another method than
// the one asked for, so strict refuses it, and a hex decoy has no name to embed.
func (o *Option) ForPlatform() (*Option, bool) {
	if kernelDecoys || o.Embedded() {
		return o, true
	}
	if o.strict || o.decoy == "" {
		return nil, false
	}
	embed := *o
	embed.method = decoyEmbed
	return &embed, true
}

// OwnSocket reports whether conn is a TCP connection of this system whose bytes reach the socket as
// they are written: not a stream inside another proxy's connection, where nothing on the way sees the
// ClientHello.
func OwnSocket(conn net.Conn) bool {
	_, isSocket := socketOf(conn)
	return isSocket
}

// Socket is the socket of conn when OwnSocket holds.
func Socket(conn net.Conn) (*net.TCPConn, bool) { return socketOf(conn) }

// socketOf does not go under a layer that changes what is written, as common.Cast does.
func socketOf(conn net.Conn) (*net.TCPConn, bool) {
	if counter, isCounter := conn.(*bufio.CounterConn); isCounter {
		conn = counter.ExtendedConn
	}
	return N.CastWriter[*net.TCPConn](conn)
}

type loggerKey struct{}

// ContextWithLogger gives the connections made with ctx the logger that tells what happened to
// their decoys; without one they are silent.
func ContextWithLogger(ctx context.Context, logger log.ContextLogger) context.Context {
	return context.WithValue(ctx, loggerKey{}, logger)
}

// LoggerOf is the logger of ContextWithLogger, one that writes nothing without it.
func LoggerOf(ctx context.Context) log.ContextLogger {
	if logger, hasLogger := ctx.Value(loggerKey{}).(log.ContextLogger); hasLogger {
		return logger
	}
	return log.NewNOPFactory().Logger()
}

func logWarning(ctx context.Context, args ...any) { LoggerOf(ctx).WarnContext(ctx, args...) }

func logInfo(ctx context.Context, args ...any) { LoggerOf(ctx).InfoContext(ctx, args...) }

func logDebug(ctx context.Context, args ...any) { LoggerOf(ctx).DebugContext(ctx, args...) }
