package finalmask

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"

	"github.com/sagernet/sing-box/common/tlsspoof"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// FakeTTLMask sends a fake before the first write of a TCP connection, on the connection's own
// socket, with a TTL (IPv6 hop limit) too small to reach the server; the kernel then retransmits
// the real bytes in its place (tlsspoof.WriteFakeTTL, the TLS spoof method fake-ttl). A filter on
// the path reads the fake as the first data of the connection; the server only gets the real
// bytes. The fake is a TLS ClientHello naming sni, or packet as it is; only its first
// len(first write) bytes are sent when the first write is shorter. ttl defaults to
// tlsspoof.DefaultFakeTTL and must be smaller than the number of hops to the server.
//
// It needs no root, only Linux or Android; a config with it fails to load elsewhere. It must be the
// last tcp mask, the one next to the socket: the first write fails when the connection under it is
// not a TCP socket.
type FakeTTLMask struct {
	SNI    string `json:"sni"`
	Packet []byte `json:"packet"`
	TTL    int    `json:"ttl"`
}

func (c *FakeTTLMask) BuildTcpmask() (internet.TCPMask, error) {
	if !tlsspoof.FakeTTLSupported {
		return nil, errors.New("fake-ttl is only supported on Linux and Android")
	}
	sni := strings.TrimSpace(c.SNI)
	if (sni == "") == (len(c.Packet) == 0) {
		return nil, errors.New("set one of sni and packet")
	}
	ttl := c.TTL
	if ttl == 0 {
		ttl = tlsspoof.DefaultFakeTTL
	}
	if ttl < 1 || ttl > 255 {
		return nil, errors.New("ttl must be from 1 to 255")
	}
	if sni != "" {
		// fail at load, not at the first connection
		if _, err := tlsspoof.BuildFakeClientHello(sni); err != nil {
			return nil, err
		}
	}
	return &fakeTTLTcpmask{sni: sni, packet: append([]byte(nil), c.Packet...), ttl: ttl}, nil
}

type fakeTTLTcpmask struct {
	sni    string
	packet []byte
	ttl    int
}

func (m *fakeTTLTcpmask) WrapConnClient(_ context.Context, conn net.Conn, _ *xnet.Destination, _ *internet.MaskDialer) (net.Conn, error) {
	return &fakeTTLConn{Conn: conn, mask: m}, nil
}

// WrapConnServer leaves the connection as it is: the fake is only sent by a client.
func (m *fakeTTLTcpmask) WrapConnServer(_ context.Context, conn net.Conn) (net.Conn, error) {
	return conn, nil
}

// fake is the fake of one connection: a ClientHello is made anew for each, like a browser's.
func (m *fakeTTLTcpmask) fake() ([]byte, error) {
	if m.sni != "" {
		return tlsspoof.BuildFakeClientHello(m.sni)
	}
	return m.packet, nil
}

// fakeTTLConn sends the fake with its first non-empty write.
type fakeTTLConn struct {
	net.Conn
	mask *fakeTTLTcpmask

	access sync.Mutex
	sent   bool
}

func (c *fakeTTLConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return c.Conn.Write(b)
	}
	c.access.Lock()
	if c.sent {
		c.access.Unlock()
		return c.Conn.Write(b)
	}
	defer c.access.Unlock()
	c.sent = true
	fake, err := c.mask.fake()
	if err != nil {
		return 0, err
	}
	return tlsspoof.WriteFakeTTL(c.Conn, fake, b, c.mask.ttl)
}
