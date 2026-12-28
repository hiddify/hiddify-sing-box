package finalmask

import (
	"context"
	"errors"
	"net"
	"strings"

	"github.com/sagernet/sing-box/hiddify/decoy222"
	"github.com/sagernet/sing-box/option"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

const decoy222Type = "decoy222"

// Decoy222Mask sends the first bytes of a TLS ClientHello as a decoy that names another server and
// is dropped on the way, then the rest; the real first bytes follow as a retransmission. Mode is
// what stands after "Decoy222." in the dialMode of patterniha's Xray-core, such as
// "auto.example.com": see package decoy222.
//
// It must be the last tcp mask, the one next to the socket, under no mask that splits the ClientHello
// (fragment). A connection that is not a socket, such as one through a detour, is left as it is: the
// filter does not see its ClientHello.
type Decoy222Mask struct {
	Mode string `json:"mode"`
}

func (c *Decoy222Mask) BuildTcpmask() (internet.TCPMask, error) {
	asked, ok := decoy222.Parse(strings.TrimSpace(c.Mode))
	if !ok {
		return nil, errors.New("invalid mode, want " + decoy222.Syntax)
	}
	decoy, ok := asked.ForPlatform()
	if !ok {
		return nil, errors.New("hex and strict work only on Linux, Android and Windows")
	}
	return &decoy222Tcpmask{decoy}, nil
}

type decoy222Tcpmask struct {
	decoy *decoy222.Option
}

func (m *decoy222Tcpmask) WrapConnClient(ctx context.Context, conn net.Conn, dest *xnet.Destination, dialer *internet.MaskDialer) (net.Conn, error) {
	if !decoy222.OwnSocket(conn) {
		return conn, nil
	}
	if m.decoy.Embedded() {
		return decoy222.NewEmbedConn(ctx, conn, m.decoy)
	}
	// a probe goes to the address of this connection: the server may have others, farther or nearer
	remote := xnet.DestinationFromAddr(conn.RemoteAddr())
	return decoy222.NewConn(ctx, conn, m.decoy, func(ctx context.Context, ttl int) (net.Conn, error) {
		return dialer.DialTCP(decoy222.ContextWithProbeTTL(ctx, ttl), remote)
	})
}

// WrapConnServer leaves the connection as it is: only a client sends a ClientHello.
func (m *decoy222Tcpmask) WrapConnServer(_ context.Context, conn net.Conn) (net.Conn, error) {
	return conn, nil
}

// HasDecoy222 tells whether a decoy222 mask is among the tcp masks of options.
func HasDecoy222(options *option.FinalMaskOptions) bool {
	if options == nil {
		return false
	}
	for _, mask := range options.TCP {
		if strings.EqualFold(mask.Type, decoy222Type) {
			return true
		}
	}
	return false
}

// DecoyCarrier lets the TLS client find a decoy222 mask that takes its decoy from it.
func (c *tcpMaskConn) DecoyCarrier() net.Conn {
	return c.Conn
}
