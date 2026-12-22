package masque

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/stretchr/testify/require"
)

// hFold is the one's complement sum of data, folded, computed apart from onesSum.
func hFold(data ...[]byte) uint16 {
	var sum uint64
	for _, part := range data {
		for i := 0; i < len(part); i += 2 {
			word := uint64(part[i]) << 8
			if i+1 < len(part) {
				word |= uint64(part[i+1])
			}
			sum += word
		}
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return uint16(sum)
}

// hSplitProbe returns the source, destination and UDP segment of a probe, checking its checksums.
func hSplitProbe(t *testing.T, packet []byte) (netip.Addr, netip.Addr, []byte) {
	var source, destination netip.Addr
	var udp []byte
	if packet[0]>>4 == 4 {
		require.Equal(t, uint16(0xffff), hFold(packet[:20]), "IPv4 header checksum")
		require.Equal(t, len(packet), int(binary.BigEndian.Uint16(packet[2:])))
		require.Equal(t, byte(17), packet[9])
		source, destination, udp = netip.AddrFrom4([4]byte(packet[12:16])), netip.AddrFrom4([4]byte(packet[16:20])), packet[20:]
	} else {
		require.Equal(t, byte(0x60), packet[0])
		require.Equal(t, len(packet)-40, int(binary.BigEndian.Uint16(packet[4:])))
		require.Equal(t, byte(17), packet[6])
		source, destination, udp = netip.AddrFrom16([16]byte(packet[8:24])), netip.AddrFrom16([16]byte(packet[24:40])), packet[40:]
	}
	pseudo := []byte{0, 17, byte(len(udp) >> 8), byte(len(udp))}
	require.Equal(t, uint16(0xffff), hFold(source.AsSlice(), destination.AsSlice(), pseudo, udp), "UDP checksum")
	require.Equal(t, len(udp), int(binary.BigEndian.Uint16(udp[4:])))
	return source, destination, udp
}

func TestH_DNSProbePacket(t *testing.T) {
	for _, pair := range [][2]string{{"172.16.0.2", "9.9.9.9"}, {"2606:4700:110:8a36::1", "2620:fe::fe"}} {
		source, resolver := netip.MustParseAddr(pair[0]), netip.MustParseAddr(pair[1])
		packet := buildDNSProbe(source, resolver, 50000, 0x1234)
		gotSource, gotDestination, udp := hSplitProbe(t, packet)
		require.Equal(t, source, gotSource)
		require.Equal(t, resolver, gotDestination)
		require.Equal(t, uint16(50000), binary.BigEndian.Uint16(udp[0:]))
		require.Equal(t, uint16(53), binary.BigEndian.Uint16(udp[2:]))
		var message dnsmessage.Message
		require.NoError(t, message.Unpack(udp[8:]))
		require.Equal(t, uint16(0x1234), message.ID)
		require.True(t, message.RecursionDesired)
		require.Len(t, message.Questions, 1)
		require.Equal(t, "cloudflare.com.", message.Questions[0].Name.String())
		require.Equal(t, dnsmessage.TypeA, message.Questions[0].Type)
	}
}

// hAnswer is the answer of resolver to a probe: the addresses and ports swapped, QR set.
func hAnswer(probe []byte) []byte {
	answer := append([]byte(nil), probe...)
	var udp []byte
	if answer[0]>>4 == 4 {
		var source [4]byte
		copy(source[:], answer[12:16])
		copy(answer[12:16], answer[16:20])
		copy(answer[16:20], source[:])
		udp = answer[20:]
	} else {
		var source [16]byte
		copy(source[:], answer[8:24])
		copy(answer[8:24], answer[24:40])
		copy(answer[24:40], source[:])
		udp = answer[40:]
	}
	sourcePort := binary.BigEndian.Uint16(udp[0:])
	binary.BigEndian.PutUint16(udp[0:], 53)
	binary.BigEndian.PutUint16(udp[2:], sourcePort)
	udp[10] |= 0x80
	return answer
}

func TestH_DNSProbeAnswer(t *testing.T) {
	source, resolver := netip.MustParseAddr("172.16.0.2"), netip.MustParseAddr("9.9.9.9")
	resolvers := []netip.Addr{resolver}
	probe := buildDNSProbe(source, resolver, 50000, 7)
	answer := hAnswer(probe)
	require.True(t, isDNSProbeAnswer(answer, resolvers, 50000, 7))
	require.False(t, isDNSProbeAnswer(probe, resolvers, 50000, 7), "the query itself")
	require.False(t, isDNSProbeAnswer(answer, resolvers, 50000, 8), "another id")
	require.False(t, isDNSProbeAnswer(answer, resolvers, 50001, 7), "another port")
	require.False(t, isDNSProbeAnswer(answer, []netip.Addr{netip.MustParseAddr("8.8.8.8")}, 50000, 7), "another resolver")
	require.False(t, isDNSProbeAnswer(answer[:30], resolvers, 50000, 7), "cut")
	v6 := hAnswer(buildDNSProbe(netip.MustParseAddr("2606:4700::1"), netip.MustParseAddr("2620:fe::fe"), 50000, 7))
	require.True(t, isDNSProbeAnswer(v6, []netip.Addr{netip.MustParseAddr("2620:fe::fe")}, 50000, 7))
}

func TestH_DataCheckRoute(t *testing.T) {
	v4, v6 := netip.MustParsePrefix("172.16.0.2/32"), netip.MustParsePrefix("2606:4700::1/128")
	source, resolvers, err := dataCheckRoute([]netip.Prefix{v6, v4}, nil)
	require.NoError(t, err)
	require.Equal(t, v4.Addr(), source)
	require.Equal(t, DefaultDataCheckResolvers[:4], resolvers)
	source, resolvers, err = dataCheckRoute([]netip.Prefix{v6}, nil)
	require.NoError(t, err)
	require.Equal(t, v6.Addr(), source)
	require.Equal(t, DefaultDataCheckResolvers[4:], resolvers)
	_, _, err = dataCheckRoute([]netip.Prefix{v6}, []netip.Addr{netip.MustParseAddr("1.1.1.1")})
	require.Error(t, err)
}

// hDataConn is a tunnel connection whose resolvers in answering answer each query.
type hDataConn struct {
	access    sync.Mutex
	answering map[netip.Addr]bool
	sent      []netip.Addr
	sentAt    []time.Time
	inbound   chan []byte
	closed    chan struct{}
	closeOnce sync.Once
}

func hNewDataConn(answering ...netip.Addr) *hDataConn {
	conn := &hDataConn{answering: map[netip.Addr]bool{}, inbound: make(chan []byte, 64), closed: make(chan struct{})}
	for _, resolver := range answering {
		conn.answering[resolver] = true
	}
	return conn
}

func (c *hDataConn) WritePacket(b []byte) ([]byte, error) {
	destination := netip.AddrFrom4([4]byte(b[16:20]))
	c.access.Lock()
	c.sent = append(c.sent, destination)
	c.sentAt = append(c.sentAt, time.Now())
	answer := c.answering[destination]
	c.access.Unlock()
	if answer {
		c.inbound <- hAnswer(b)
	}
	return nil, nil
}

func (c *hDataConn) ReadPacket(b []byte, _ bool) (int, error) {
	select {
	case packet := <-c.inbound:
		return copy(b, packet), nil
	case <-c.closed:
		return 0, errors.New("closed")
	}
}

func (c *hDataConn) close() { c.closeOnce.Do(func() { close(c.closed) }) }

func (c *hDataConn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

func (c *hDataConn) sentTo() []netip.Addr {
	c.access.Lock()
	defer c.access.Unlock()
	return append([]netip.Addr(nil), c.sent...)
}

// hCheckTunnel is a tunnel with the data check on, fast.
func hCheckTunnel(resend time.Duration, timeout time.Duration) *Tunnel {
	return &Tunnel{options: TunnelOptions{
		Address:   []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
		DataCheck: DataCheckOptions{Enabled: true, Timeout: timeout, Answers: 2, Resend: resend},
	}}
}

// Resolvers are asked in turn; after an answer the next query goes at once, so two answers from
// resolvers 2 and 3 pass in less than one resend after the first silent query.
func TestH_DataCheckFollowsAnswer(t *testing.T) {
	resolvers := DefaultDataCheckResolvers[:4]
	conn := hNewDataConn(resolvers[1], resolvers[2])
	tunnel := hCheckTunnel(300*time.Millisecond, 5*time.Second)
	start := time.Now()
	require.NoError(t, tunnel.checkData(context.Background(), conn, conn.close))
	require.Less(t, time.Since(start), 2*300*time.Millisecond)
	require.False(t, conn.isClosed(), "a passed check leaves the leg open")
	sent := conn.sentTo()
	require.GreaterOrEqual(t, len(sent), 3)
	require.Equal(t, resolvers[:3], sent[:3])
	conn.access.Lock()
	require.Less(t, conn.sentAt[2].Sub(conn.sentAt[1]), 100*time.Millisecond, "at once after the answer")
	conn.access.Unlock()
}

// No answer fails the check after Timeout, and ends the leg.
func TestH_DataCheckTimeout(t *testing.T) {
	conn := hNewDataConn()
	tunnel := hCheckTunnel(50*time.Millisecond, 300*time.Millisecond)
	start := time.Now()
	err := tunnel.checkData(context.Background(), conn, conn.close)
	require.ErrorContains(t, err, "0 of 2 DNS answers")
	require.GreaterOrEqual(t, time.Since(start), 300*time.Millisecond)
	require.Less(t, time.Since(start), 2*time.Second)
	require.True(t, conn.isClosed())
	require.Greater(t, len(conn.sentTo()), 3, "resent")
}

type hDevice struct {
	access  sync.Mutex
	written [][]byte
}

func (d *hDevice) ReadPacket([]byte) (int, error) { select {} }

func (d *hDevice) WritePacket(pkt []byte) error {
	d.access.Lock()
	defer d.access.Unlock()
	d.written = append(d.written, append([]byte(nil), pkt...))
	return nil
}

// A packet of another flow that arrives during the check goes on to the device.
func TestH_DataCheckForwardsOtherPackets(t *testing.T) {
	resolvers := DefaultDataCheckResolvers[:4]
	conn := hNewDataConn(resolvers[0], resolvers[1])
	other := buildDNSProbe(netip.MustParseAddr("1.2.3.4"), netip.MustParseAddr("172.16.0.2"), 53, 1)
	conn.inbound <- other
	device := &hDevice{}
	tunnel := hCheckTunnel(time.Second, 5*time.Second)
	tunnel.tunnelDevice = device
	require.NoError(t, tunnel.checkData(context.Background(), conn, conn.close))
	require.Equal(t, [][]byte{other}, device.written)
}

// In auto, an HTTP/3 leg that connects but carries nothing loses to HTTP/2.
func TestH_AutoPrefersLegWithData(t *testing.T) {
	legs := &hLegs{behavior: map[bool]string{false: "open", true: "open"}}
	tunnel := hAutoTunnel(t, legs)
	tunnel.options.DataCheck = DataCheckOptions{Enabled: true}
	original := checkData
	t.Cleanup(func() { checkData = original })
	var checked []bool
	var access sync.Mutex
	checkData = func(e *Tunnel, ctx context.Context, conn dataConn, closeConn func()) error {
		access.Lock()
		defer access.Unlock()
		http2 := len(checked) > 0 // HTTP/3 starts first
		checked = append(checked, http2)
		if !http2 {
			return errors.New("no data")
		}
		return nil
	}
	tunnel.SetFailover(nil, func(net.Addr, bool) net.Addr { return nil })
	conn, err := tunnel.connect(tunnel.ctx)
	require.NoError(t, err)
	require.True(t, conn.http2)
	require.Equal(t, []bool{false, true}, legs.reset())
	require.Equal(t, 1, tunnel.failures[false], "HTTP/3 is charged")
}

// Off (the zero value), the check never runs.
func TestH_DataCheckOffByDefault(t *testing.T) {
	legs := &hLegs{behavior: map[bool]string{false: "ok"}}
	tunnel := hAutoTunnel(t, legs)
	tunnel.options.Mode = ModeHTTP3
	original := checkData
	t.Cleanup(func() { checkData = original })
	checkData = func(*Tunnel, context.Context, dataConn, func()) error {
		t.Fatal("the data check ran")
		return nil
	}
	_, err := tunnel.connect(tunnel.ctx)
	require.NoError(t, err)
}
