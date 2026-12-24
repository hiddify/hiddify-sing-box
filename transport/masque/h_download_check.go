package masque

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mDNS "github.com/miekg/dns"
)

// The download of the data check: small packets pass on a connection that is about to stall, so two
// DNS answers say little about it. After them, the leg downloads Download bytes over HTTP before it
// counts as connected, through a netstack of its own, as the tunnel's belongs to its connection in
// use. A leg fails only when it goes silent: a download server that refuses, is down or sends less
// says nothing about the leg, which DNS answers have shown to work.

// Defaults of the download of the data check.
const (
	DefaultDataCheckDownload     = 100 * 1024
	DefaultDataCheckDownloadURL  = "http://speed.cloudflare.com/__down?bytes={bytes}"
	DefaultDataCheckDownloadIdle = 5 * time.Second
	// dataCheckDownloadLimit passes a leg whose download still goes on: it is slow, not stalled.
	dataCheckDownloadLimit = 15 * time.Second
	// dataCheckDNSTimeout is how long a resolver has for the download server's address.
	dataCheckDNSTimeout = 2 * time.Second
)

// downloadFlow is a flow of the check's own netstack, by which its packets are told from those of
// the tunnel's flows.
type downloadFlow struct {
	protocol byte
	remote   netip.AddrPort
	port     uint16
}

// flowOf is the flow of an IP packet, seen from the tunnel; false when it is no TCP or UDP.
func flowOf(packet []byte, inbound bool) (flow downloadFlow, ok bool) {
	var source, destination netip.Addr
	var transport []byte
	switch {
	case len(packet) >= 20 && packet[0]>>4 == 4:
		headerLen := int(packet[0]&0x0f) * 4
		if headerLen < 20 || len(packet) < headerLen {
			return
		}
		flow.protocol = packet[9]
		source, destination = netip.AddrFrom4([4]byte(packet[12:16])), netip.AddrFrom4([4]byte(packet[16:20]))
		transport = packet[headerLen:]
	case len(packet) >= 40 && packet[0]>>4 == 6:
		flow.protocol = packet[6]
		source, destination = netip.AddrFrom16([16]byte(packet[8:24])), netip.AddrFrom16([16]byte(packet[24:40]))
		transport = packet[40:]
	default:
		return
	}
	if flow.protocol != 6 && flow.protocol != 17 || len(transport) < 4 {
		return
	}
	sourcePort, destinationPort := binary.BigEndian.Uint16(transport), binary.BigEndian.Uint16(transport[2:])
	if inbound {
		flow.remote, flow.port = netip.AddrPortFrom(source, sourcePort), destinationPort
	} else {
		flow.remote, flow.port = netip.AddrPortFrom(destination, destinationPort), sourcePort
	}
	return flow, true
}

// downloadCheck is one run of the download check.
type downloadCheck struct {
	tunnel    *Tunnel
	device    Device
	resolvers []netip.Addr
	flows     sync.Map // downloadFlow -> nothing
	bytes     atomic.Int64
	last      atomic.Int64 // when a packet of the check last came in, in nanoseconds since start
	start     time.Time
	// passNext passes the leg at the next packet of the check: no URL gave enough, or time is up
	passNext atomic.Bool
}

func (c *downloadCheck) silence() time.Duration {
	return time.Since(c.start) - time.Duration(c.last.Load())
}

// checkDownload downloads through conn, a leg whose DNS answers came, as checkData does its part:
// closeConn ends the leg, and the caller must not use conn after an error.
func (e *Tunnel) checkDownload(ctx context.Context, conn dataConn, closeConn func()) error {
	options := e.options.DataCheck
	_, resolvers, err := dataCheckRoute(e.options.Address, options.Resolvers)
	if err != nil {
		return err
	}
	mtu := max(e.options.MTU, DefaultMTU)
	device, err := NewDevice(DeviceOptions{Context: ctx, Logger: e.logger, MTU: mtu, Address: e.options.Address})
	if err != nil {
		return E.Cause(err, "MASQUE data check: create device")
	}
	check := &downloadCheck{tunnel: e, device: device, resolvers: resolvers, start: time.Now()}
	var (
		packets        = NewNetstackAdapter(device)
		runCtx, cancel = context.WithCancel(ctx)
		failed         atomic.Pointer[error]
		wait           sync.WaitGroup
	)
	stopContext := context.AfterFunc(ctx, closeConn)
	wait.Add(2)
	go func() { // the packets of the check's netstack go out
		defer wait.Done()
		buffer := make([]byte, mtu)
		for {
			n, err := packets.ReadPacket(buffer)
			if err != nil {
				return
			}
			if flow, ok := flowOf(buffer[:n], false); ok {
				check.flows.Store(flow, nil)
			}
			if icmp, err := conn.WritePacket(buffer[:n]); err == nil && len(icmp) > 0 {
				_ = packets.WritePacket(icmp)
			}
		}
	}()
	go func() {
		defer wait.Done()
		if err := check.run(runCtx, options); err != nil && runCtx.Err() == nil {
			failed.Store(&err)
			closeConn()
		}
	}()
	defer func() {
		cancel()
		_ = device.Close()
		wait.Wait()
	}()
	buffer := make([]byte, mtu)
	for {
		n, err := conn.ReadPacket(buffer, true)
		if err != nil {
			stopContext()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if reason := failed.Load(); reason != nil {
				return *reason
			}
			return E.Cause(err, "MASQUE data check")
		}
		flow, ok := flowOf(buffer[:n], true)
		if ok {
			_, ok = check.flows.Load(flow)
		}
		if !ok { // a packet of a flow that was open on the last connection: it goes on to its socket
			if e.tunnelDevice != nil {
				_ = e.tunnelDevice.WritePacket(buffer[:n])
			}
			continue
		}
		check.last.Store(int64(time.Since(check.start)))
		if flow.protocol == 6 {
			check.bytes.Add(int64(n))
		}
		if check.passNext.Load() || check.bytes.Load() >= int64(options.Download) {
			cancel() // before anything else: from here on, run fails nothing
			if !stopContext() {
				return ctx.Err()
			}
			if reason := failed.Load(); reason != nil { // it went silent just before
				return *reason
			}
			e.logger.DebugContext(ctx, "MASQUE data check: ", check.bytes.Load(), " bytes in ", time.Since(check.start))
			return nil
		}
		_ = packets.WritePacket(buffer[:n])
	}
}

// run downloads from the URLs in turn; the reader of checkDownload ends the check when enough came.
// An error is a leg that went silent.
func (c *downloadCheck) run(ctx context.Context, options DataCheckOptions) error {
	limit := time.AfterFunc(dataCheckDownloadLimit, func() { c.passNext.Store(true) })
	defer limit.Stop()
	urls := options.DownloadURLs
	if len(urls) == 0 {
		urls = []string{DefaultDataCheckDownloadURL}
	}
	for _, url := range urls {
		before := c.bytes.Load()
		c.last.Store(int64(time.Since(c.start)))
		err := c.whileAlive(ctx, options.DownloadIdle, func(ctx context.Context) error {
			return c.download(ctx, strings.ReplaceAll(url, "{bytes}", strconv.Itoa(options.Download)))
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if c.silence() >= options.DownloadIdle && c.bytes.Load() > before {
			return E.New("MASQUE data check: the download stalled after ", c.bytes.Load(), " of ", options.Download, " bytes")
		}
		c.tunnel.logger.DebugContext(ctx, "MASQUE data check: ", url, " gave ", c.bytes.Load()-before, " of ", options.Download, " bytes: ", err)
	}
	// no server gave enough, which says nothing about the leg: one more answer of any kind passes it
	c.passNext.Store(true)
	c.last.Store(int64(time.Since(c.start)))
	_ = c.whileAlive(ctx, options.DownloadIdle, func(ctx context.Context) error {
		for ctx.Err() == nil {
			_, _ = c.lookup(ctx, "cloudflare.com")
		}
		return ctx.Err()
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return E.New("MASQUE data check: nothing came back in ", options.DownloadIdle)
}

// whileAlive runs do until it returns or no packet of the check came in for idle.
func (c *downloadCheck) whileAlive(ctx context.Context, idle time.Duration, do func(ctx context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- do(ctx) }()
	for {
		timer := time.NewTimer(max(idle-c.silence(), time.Millisecond))
		select {
		case err := <-done:
			timer.Stop()
			return err
		case <-timer.C:
			if c.silence() >= idle {
				cancel()
				<-done
				return E.New("nothing came in for ", idle)
			}
		}
	}
}

func (c *downloadCheck) download(ctx context.Context, url string) error {
	transport := &http.Transport{
		DisableKeepAlives:  true,
		DisableCompression: true, // the bytes on the wire count
		DialContext: func(ctx context.Context, _ string, address string) (net.Conn, error) {
			destination := M.ParseSocksaddr(address)
			if destination.IsDomain() {
				resolved, err := c.lookup(ctx, destination.Fqdn)
				if err != nil {
					return nil, err
				}
				destination = M.SocksaddrFrom(resolved, destination.Port)
			}
			return c.device.DialContext(ctx, N.NetworkTCP, destination)
		},
	}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return E.New("HTTP status ", response.Status)
	}
	_, err = io.Copy(io.Discard, response.Body)
	return err
}

// lookup asks the resolvers in turn, through the leg, for an address of domain of their family.
func (c *downloadCheck) lookup(ctx context.Context, domain string) (netip.Addr, error) {
	recordType := mDNS.TypeA
	if c.resolvers[0].Is6() {
		recordType = mDNS.TypeAAAA
	}
	var errs []error
	for _, resolver := range c.resolvers {
		if ctx.Err() != nil {
			return netip.Addr{}, ctx.Err()
		}
		address, err := c.lookupWith(ctx, resolver, domain, recordType)
		if err == nil {
			return address, nil
		}
		errs = append(errs, err)
	}
	return netip.Addr{}, E.Errors(errs...)
}

func (c *downloadCheck) lookupWith(ctx context.Context, resolver netip.Addr, domain string, recordType uint16) (netip.Addr, error) {
	conn, err := c.device.DialContext(ctx, N.NetworkUDP, M.SocksaddrFrom(resolver, 53))
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(dataCheckDNSTimeout))
	dnsConn := &mDNS.Conn{Conn: conn}
	query := new(mDNS.Msg).SetQuestion(mDNS.Fqdn(domain), recordType)
	if err = dnsConn.WriteMsg(query); err != nil {
		return netip.Addr{}, err
	}
	answer, err := dnsConn.ReadMsg()
	if err != nil {
		return netip.Addr{}, err
	}
	for _, record := range answer.Answer {
		var ip net.IP
		switch record := record.(type) {
		case *mDNS.A:
			ip = record.A
		case *mDNS.AAAA:
			ip = record.AAAA
		}
		if address, ok := netip.AddrFromSlice(ip); ok {
			return address.Unmap(), nil
		}
	}
	return netip.Addr{}, E.New("no address of ", domain, " from ", resolver)
}
