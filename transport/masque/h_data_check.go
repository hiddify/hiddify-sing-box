package masque

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

// The data check (Aether 4e5b21b and ae36140): CONNECT-IP can succeed while no packet flows (a
// filter drops HTTP/3 datagrams after the handshake, or a server accepts the request and forwards
// nothing), and the tunnel would count as connected and carry nothing; in auto mode HTTP/3 would
// win and HTTP/2 never get its chance. With the check on, each leg, once CONNECT-IP succeeds,
// sends a DNS query (cloudflare.com A) as a raw UDP packet from the tunnel's address through the
// tunnel to public resolvers, in turn, and counts their answers: a leg without enough answers in
// time fails, so the other leg or the failover takes over.

// Defaults of the data check.
const (
	DefaultDataCheckTimeout = 10 * time.Second
	DefaultDataCheckAnswers = 2
	DefaultDataCheckResend  = 700 * time.Millisecond
)

// DefaultDataCheckResolvers are asked in turn when no resolver is configured: Quad9, OpenDNS,
// AdGuard and Google, as Aether's, which moved off 8.8.8.8 alone because it answers few queries
// from WARP's crowded exits.
var DefaultDataCheckResolvers = []netip.Addr{
	netip.MustParseAddr("9.9.9.9"),
	netip.MustParseAddr("208.67.222.222"),
	netip.MustParseAddr("94.140.14.14"),
	netip.MustParseAddr("8.8.8.8"),
	netip.MustParseAddr("2620:fe::fe"),
	netip.MustParseAddr("2620:119:35::35"),
	netip.MustParseAddr("2a10:50c0::ad1:ff"),
	netip.MustParseAddr("2001:4860:4860::8888"),
}

// DataCheckOptions are the settings of the data check; the zero value is off.
type DataCheckOptions struct {
	Enabled bool
	// Timeout is how long the check waits for its answers.
	Timeout time.Duration
	// Answers is how many answers pass the check.
	Answers int
	// Resend is the time after which a query is sent again, to the next resolver; an answer sends
	// the next query at once.
	Resend time.Duration
	// Resolvers are asked in turn, those of the family of the tunnel address used.
	Resolvers []netip.Addr
	// Download is how many bytes a leg downloads after the answers, before it counts as connected
	// (see h_download_check.go); none when 0.
	Download int
	// DownloadURLs are tried in turn, "{bytes}" in them being Download; DefaultDataCheckDownloadURL
	// when empty.
	DownloadURLs []string
	// DownloadIdle is how long the download may bring nothing before the leg fails.
	DownloadIdle time.Duration
}

// dataConn is the part of *connectip.Conn the data check uses.
type dataConn interface {
	ReadPacket(b []byte, allowAny bool) (int, error)
	WritePacket(b []byte) ([]byte, error)
}

// checkData is (*Tunnel).checkData; tests replace it.
var checkData = (*Tunnel).checkData

// checkDownload is (*Tunnel).checkDownload; tests replace it.
var checkDownload = (*Tunnel).checkDownload

// checkData runs the data check on conn, a leg that just connected. closeConn ends the leg; the
// check calls it to end its read when time is up or ctx ends, and the caller must not use conn
// after an error.
func (e *Tunnel) checkData(ctx context.Context, conn dataConn, closeConn func()) error {
	options := e.options.DataCheck
	source, resolvers, err := dataCheckRoute(e.options.Address, options.Resolvers)
	if err != nil {
		return err
	}
	var random [4]byte
	_, _ = rand.Read(random[:])
	id := binary.BigEndian.Uint16(random[:2])
	port := 49152 + binary.BigEndian.Uint16(random[2:])%16384
	var (
		answered = make(chan struct{}, 1)
		done     = make(chan struct{})
		timedOut atomic.Bool
		wait     sync.WaitGroup
	)
	timer := time.AfterFunc(options.Timeout, func() {
		timedOut.Store(true)
		closeConn()
	})
	stopContext := context.AfterFunc(ctx, closeConn)
	wait.Add(1)
	go func() { // the queries: one now, one on each answer, one after each Resend without one
		defer wait.Done()
		ticker := time.NewTicker(options.Resend)
		defer ticker.Stop()
		for turn := 0; ; turn++ {
			_, _ = conn.WritePacket(buildDNSProbe(source, resolvers[turn%len(resolvers)], port, id))
			select {
			case <-done:
				return
			case <-answered:
				ticker.Reset(options.Resend)
			case <-ticker.C:
			}
		}
	}()
	defer func() {
		close(done)
		wait.Wait()
	}()
	buffer := make([]byte, max(int(e.options.MTU), DefaultMTU))
	answers := 0
	for {
		n, err := conn.ReadPacket(buffer, true)
		if err != nil {
			timer.Stop()
			stopContext()
			if timedOut.Load() {
				return E.New("MASQUE data check: ", answers, " of ", options.Answers, " DNS answers through the tunnel in ", options.Timeout)
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return E.Cause(err, "MASQUE data check")
		}
		if !isDNSProbeAnswer(buffer[:n], resolvers, port, id) {
			// a packet of a flow that was open on the last connection: it goes on to its socket
			if e.tunnelDevice != nil {
				_ = e.tunnelDevice.WritePacket(buffer[:n])
			}
			continue
		}
		answers++
		if answers >= options.Answers {
			// the timer or ctx may have closed conn just now: then the leg is gone
			stoppedTimer, stoppedContext := timer.Stop(), stopContext()
			if !stoppedTimer {
				return E.New("MASQUE data check: the answers came as the time ran out (", options.Timeout, ")")
			}
			if !stoppedContext {
				return ctx.Err()
			}
			return nil
		}
		select {
		case answered <- struct{}{}:
		default:
		}
	}
}

// dataCheckRoute is the tunnel address the queries come from, its first IPv4 one when a resolver
// is IPv4 and else its first IPv6 one, and the resolvers of that family.
func dataCheckRoute(addresses []netip.Prefix, resolvers []netip.Addr) (netip.Addr, []netip.Addr, error) {
	if len(resolvers) == 0 {
		resolvers = DefaultDataCheckResolvers
	}
	for _, v6 := range []bool{false, true} {
		var family []netip.Addr
		for _, resolver := range resolvers {
			if resolver.Unmap().Is6() == v6 {
				family = append(family, resolver.Unmap())
			}
		}
		if len(family) == 0 {
			continue
		}
		for _, prefix := range addresses {
			if address := prefix.Addr().Unmap(); address.Is6() == v6 {
				return address, family, nil
			}
		}
	}
	return netip.Addr{}, nil, E.New("MASQUE data check: no resolver of the family of the tunnel's addresses")
}

// dnsProbeQuestion is the question of the query: cloudflare.com, type A, class IN.
var dnsProbeQuestion = []byte{10, 'c', 'l', 'o', 'u', 'd', 'f', 'l', 'a', 'r', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}

// buildDNSProbe is an IPv4 or IPv6 UDP packet from source:port to resolver:53 that asks
// cloudflare.com A with id.
func buildDNSProbe(source netip.Addr, resolver netip.Addr, port uint16, id uint16) []byte {
	return buildPaddedDNSProbe(source, resolver, port, id, 0)
}

// dnsPaddingOverhead is the size of an EDNS(0) OPT record with one padding option, without the
// padding: the record's name, type, class, TTL and length, then the option's code and length.
const dnsPaddingOverhead = 11 + 4

// buildPaddedDNSProbe is buildDNSProbe with an EDNS(0) padding option (RFC 7830) that brings the
// IP packet to size bytes; none when size is 0 or too small for it. The handoff sends it to see
// that a packet of about a full datagram goes through the new path, as Aether's does.
func buildPaddedDNSProbe(source netip.Addr, resolver netip.Addr, port uint16, id uint16, size int) []byte {
	dns := make([]byte, 12, 12+len(dnsProbeQuestion))
	binary.BigEndian.PutUint16(dns[0:], id)
	binary.BigEndian.PutUint16(dns[2:], 0x0100) // recursion desired
	binary.BigEndian.PutUint16(dns[4:], 1)      // one question
	dns = append(dns, dnsProbeQuestion...)
	ipHeader := 40
	if source.Is4() {
		ipHeader = 20
	}
	if padding := size - ipHeader - 8 - len(dns) - dnsPaddingOverhead; size > 0 && padding >= 0 {
		binary.BigEndian.PutUint16(dns[10:], 1) // one additional record: the OPT
		dns = append(dns,
			0,     // the root name
			0, 41, // OPT
			0x04, 0xd0, // a UDP payload of 1232 bytes
			0, 0, 0, 0, // extended RCODE, version and flags
			byte((4+padding)>>8), byte(4+padding),
			0, 12, // padding
			byte(padding>>8), byte(padding))
		dns = append(dns, make([]byte, padding)...)
	}
	udp := make([]byte, 8, 8+len(dns))
	binary.BigEndian.PutUint16(udp[0:], port)
	binary.BigEndian.PutUint16(udp[2:], 53)
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(dns)))
	udp = append(udp, dns...)
	checksum := udpChecksum(source, resolver, udp)
	binary.BigEndian.PutUint16(udp[6:], checksum)
	if source.Is4() {
		ip := make([]byte, 20, 20+len(udp))
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], uint16(20+len(udp)))
		ip[8] = 64 // TTL
		ip[9] = 17 // UDP
		copy(ip[12:16], source.AsSlice())
		copy(ip[16:20], resolver.AsSlice())
		binary.BigEndian.PutUint16(ip[10:], ^onesSum(0, ip))
		return append(ip, udp...)
	}
	ip := make([]byte, 40, 40+len(udp))
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:], uint16(len(udp)))
	ip[6] = 17 // UDP
	ip[7] = 64 // hop limit
	copy(ip[8:24], source.AsSlice())
	copy(ip[24:40], resolver.AsSlice())
	return append(ip, udp...)
}

// udpChecksum is the UDP checksum of segment (its checksum field zero) from source to destination.
func udpChecksum(source netip.Addr, destination netip.Addr, segment []byte) uint16 {
	sum := uint32(onesSum(0, source.AsSlice()))
	sum = uint32(onesSum(sum, destination.AsSlice()))
	sum += 17 + uint32(len(segment))
	checksum := ^onesSum(sum, segment)
	if checksum == 0 {
		return 0xffff
	}
	return checksum
}

// onesSum adds data as 16-bit words to sum in one's complement and folds the result.
func onesSum(sum uint32, data []byte) uint16 {
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i:]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return uint16(sum)
}

// isDNSProbeAnswer reports an answer to buildDNSProbe(_, one of resolvers, port, id): UDP from
// the resolver's port 53 to port, a DNS response with id.
func isDNSProbeAnswer(packet []byte, resolvers []netip.Addr, port uint16, id uint16) bool {
	var source netip.Addr
	var udp []byte
	switch {
	case len(packet) >= 20 && packet[0]>>4 == 4:
		headerLen := int(packet[0]&0x0f) * 4
		if packet[9] != 17 || headerLen < 20 || len(packet) < headerLen {
			return false
		}
		source = netip.AddrFrom4([4]byte(packet[12:16]))
		udp = packet[headerLen:]
	case len(packet) >= 40 && packet[0]>>4 == 6:
		if packet[6] != 17 {
			return false
		}
		source = netip.AddrFrom16([16]byte(packet[8:24]))
		udp = packet[40:]
	default:
		return false
	}
	if len(udp) < 8+12 || binary.BigEndian.Uint16(udp[0:]) != 53 || binary.BigEndian.Uint16(udp[2:]) != port {
		return false
	}
	dns := udp[8:]
	if binary.BigEndian.Uint16(dns[0:]) != id || dns[2]&0x80 == 0 {
		return false
	}
	for _, resolver := range resolvers {
		if resolver == source {
			return true
		}
	}
	return false
}
