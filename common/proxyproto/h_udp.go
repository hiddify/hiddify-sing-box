package proxyproto

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	M "github.com/sagernet/sing/common/metadata"

	"github.com/pires/go-proxyproto"
	"golang.org/x/net/ipv4"
)

// A relay in front of a UDP inbound gives each client a local port of its own and says once who
// it is: with a datagram that holds nothing but a PROXY protocol header of version 2. It repeats
// that until the first answer, so a lost one does not matter.
//
// The packets themselves stay as they are, with the address of the relay: the socket keeps its
// fast paths (batches, GSO), and nothing is added to any packet. Only where a connection is
// routed the address of the relay is replaced by that of the client.

const (
	// udpClientsMax bounds the memory: 65536 ports of one relay, about 100 bytes each.
	udpClientsMax = 65536
	// udpClientTimeout after its last connection a client is forgotten: longer than any idle timeout of the protocols over UDP.
	udpClientTimeout = time.Hour
	// udpClientsSweep is how often the forgotten ones are looked for, while new ones come.
	udpClientsSweep = time.Minute
)

var (
	udpSignature    = []byte("\r\n\r\n\x00\r\nQUIT\n")
	udpClients      sync.Map // udpClientKey -> *udpClient
	udpClientsNow   atomic.Int64
	udpClientsSwept atomic.Int64 // when, in unix nanoseconds
)

// udpClientKey has the inbound that was told: the same port of this device, towards another inbound or as a TCP port, is
// somebody else.
type udpClientKey struct {
	inbound string
	relay   netip.AddrPort
}

type udpClient struct {
	source netip.AddrPort
	used   atomic.Int64 // unix nanoseconds
}

type inboundKey struct{}

// ContextWithInbound has the listeners made with the context know which inbound they belong to.
func ContextWithInbound(ctx context.Context, tag string) context.Context {
	return context.WithValue(ctx, inboundKey{}, tag)
}

// InboundFrom is the tag ContextWithInbound gave.
func InboundFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	tag, _ := ctx.Value(inboundKey{}).(string)
	return tag
}

// Source returns the client behind a relay that has announced it to inbound, or the address itself.
func Source(inbound string, source M.Socksaddr) M.Socksaddr {
	if udpClientsNow.Load() == 0 || !source.IsIP() {
		return source
	}
	if value, loaded := udpClients.Load(udpClientKey{inbound, source.Unwrap().AddrPort()}); loaded {
		client := value.(*udpClient)
		client.used.Store(time.Now().UnixNano())
		return M.SocksaddrFromNetIP(client.source)
	}
	return source
}

// announced remembers the client if the datagram is an announcement.
func announced(inbound string, packet []byte, relay net.Addr) bool {
	if len(packet) < 16 || packet[0] != udpSignature[0] || !bytes.HasPrefix(packet, udpSignature) {
		return false
	}
	size := 16 + int(packet[14])<<8 + int(packet[15])
	if len(packet) != size {
		return false
	}
	header, err := proxyproto.Read(bufio.NewReader(bytes.NewReader(packet)))
	if err != nil {
		return false
	}
	client := M.SocksaddrFromNet(header.SourceAddr).Unwrap()
	from := M.SocksaddrFromNet(relay).Unwrap()
	if header.Command != proxyproto.PROXY || !client.IsIP() || !from.IsIP() {
		return true
	}
	now := time.Now()
	if swept := udpClientsSwept.Load(); now.UnixNano()-swept >= int64(udpClientsSweep) && udpClientsSwept.CompareAndSwap(swept, now.UnixNano()) {
		forgetUDPClients(now.Add(-udpClientTimeout))
	}
	key := udpClientKey{inbound, from.AddrPort()}
	if _, known := udpClients.Load(key); !known && udpClientsNow.Load() >= udpClientsMax {
		return true
	}
	announcedClient := &udpClient{source: client.AddrPort()}
	announcedClient.used.Store(now.UnixNano())
	if _, loaded := udpClients.Swap(key, announcedClient); !loaded {
		udpClientsNow.Add(1)
	}
	return true
}

func forgetUDPClients(before time.Time) {
	udpClients.Range(func(key, value any) bool {
		if value.(*udpClient).used.Load() < before.UnixNano() {
			if _, loaded := udpClients.LoadAndDelete(key); loaded {
				udpClientsNow.Add(-1)
			}
		}
		return true
	})
}

// PacketConn hides the announcements from the protocol. Everything else of the socket is
// unchanged, so what looks for a *net.UDPConn by its methods still finds them.
type PacketConn struct {
	*net.UDPConn
	batch   *ipv4.PacketConn
	inbound string
}

func NewPacketConn(inbound string, conn *net.UDPConn) *PacketConn {
	return &PacketConn{UDPConn: conn, batch: ipv4.NewPacketConn(conn), inbound: inbound}
}

func (c *PacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.UDPConn.ReadFrom(p)
		if err != nil || !announced(c.inbound, p[:n], addr) {
			return n, addr, err
		}
	}
}

func (c *PacketConn) ReadFromUDP(p []byte) (int, *net.UDPAddr, error) {
	for {
		n, addr, err := c.UDPConn.ReadFromUDP(p)
		if err != nil || !announced(c.inbound, p[:n], addr) {
			return n, addr, err
		}
	}
}

func (c *PacketConn) ReadFromUDPAddrPort(p []byte) (int, netip.AddrPort, error) {
	for {
		n, addr, err := c.UDPConn.ReadFromUDPAddrPort(p)
		if err != nil || n < 16 || p[0] != udpSignature[0] || !announced(c.inbound, p[:n], net.UDPAddrFromAddrPort(addr)) {
			return n, addr, err
		}
	}
}

func (c *PacketConn) ReadMsgUDP(p, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error) {
	for {
		n, oobn, flags, addr, err = c.UDPConn.ReadMsgUDP(p, oob)
		if err != nil || !announced(c.inbound, p[:n], addr) {
			return
		}
	}
}

func (c *PacketConn) ReadMsgUDPAddrPort(p, oob []byte) (n, oobn, flags int, addr netip.AddrPort, err error) {
	for {
		n, oobn, flags, addr, err = c.UDPConn.ReadMsgUDPAddrPort(p, oob)
		if err != nil || n < 16 || p[0] != udpSignature[0] || !announced(c.inbound, p[:n], net.UDPAddrFromAddrPort(addr)) {
			return
		}
	}
}

// Upstream is for who sets an option of the socket. It is not ReaderReplaceable.
func (c *PacketConn) Upstream() any { return c.UDPConn }

// ReadBatch is what quic-go reads with. An announcement among the others becomes an empty
// datagram, which no protocol takes for anything.
func (c *PacketConn) ReadBatch(messages []ipv4.Message, flags int) (int, error) {
	n, err := c.batch.ReadBatch(messages, flags)
	for i := range max(n, 0) {
		message := &messages[i]
		if len(message.Buffers) > 0 && message.N >= 16 && announced(c.inbound, message.Buffers[0][:message.N], message.Addr) {
			message.N = 0
		}
	}
	return n, err
}
