package dnstt

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"strings"

	mDNS "github.com/miekg/dns"
	dnstt "github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/dns"
	"github.com/sagernet/sing-box/common/dnspool"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/xtaci/kcp-go/v5"
)

// The outbound's resolver pool (common/dnspool), which the tunnel sees as its one resolver.
//
// VayDNS itself takes the first answer without an error code for the resolver's, so the empty
// answers a filter injects before the real ones cost it the real ones; it opens its DoH and DoT
// connections past the platform's socket protection, which on a VPN loops them into the tunnel; and
// it spreads its queries over several resolvers in turns, whatever each of them drops. The pool does
// none of that, so it carries the queries unless the config turns it off.

const (
	poolMaxResolvers = 10
	// poolProbeConcurrency is how many resolvers are tested at once.
	poolProbeConcurrency = 100
	// poolWorkers is how many queries the tunnel keeps at the pool: each worker has one out.
	poolWorkers = 300
	// testWorkers is that for the test of one resolver, a handshake.
	testWorkers = 16
	// maxTestTunnels is how many of these tests run at once.
	maxTestTunnels = 8
)

// usePool reports whether the tunnel's queries go through the pool: unless smart_pool is false or
// every resolver is to have a tunnel of its own, and always for a resolver that is not plain UDP.
func usePool(options option.DnsttOptions, resolvers []dnspool.Candidate) bool {
	for _, candidate := range resolvers {
		if candidate.Auto {
			continue
		}
		if resolver, _ := getResolver(options, candidate.Address); resolver.ResolverType != dnstt.ResolverTypeUDP {
			return true
		}
	}
	return options.SmartPool.IsEnabledOr(!options.SingleResolver)
}

func poolOptions(options option.DnsttOptions) dnspool.PoolOptions {
	poolOptions := dnspool.PoolOptionsFrom(options.SmartPool)
	if options.UTLSClientHelloID != "" {
		poolOptions.UTLS = dnstt.UTLSLookup(options.UTLSClientHelloID)
	}
	return poolOptions
}

// poolResolver is the pool as VayDNS's resolver: on the loopback, so without a socket control, and
// with one socket for each worker.
func poolResolver(options option.DnsttOptions, address string) dnstt.Resolver {
	resolver := dnstt.Resolver{ResolverType: dnstt.ResolverTypeUDP, ResolverAddr: address, UDPQueriesPerSocket: -1, UDPWorkers: poolWorkers}
	if common.LowMemory {
		resolver.UDPWorkers = dnstt.DefaultUDPWorkers
	}
	if options.UdpWorkers != nil {
		resolver.UDPWorkers = *options.UdpWorkers
	}
	if options.UdpTimeout != nil {
		resolver.UDPTimeout = options.UdpTimeout.Build()
	}
	return resolver
}

// fillPool puts the resolvers that carry a tunnel to the server into the pool, the ones that worked
// before first, and tests more whenever fewer work.
func (h *Outbound) fillPool() {
	candidates := h.candidateResolvers
	history := h.loadHistory()
	history.Sort(candidates)
	discovery := h.options.SmartPool.DiscoveryOptions()
	want, concurrency := poolMaxResolvers, poolProbeConcurrency
	if discovery.Want > 0 {
		want = discovery.Want
	}
	if discovery.Concurrency > 0 {
		concurrency = discovery.Concurrency
	}
	h.pool.Fill(h.ctx, h.logger, dnspool.FillOptions{
		Candidates:  candidates,
		Probe:       h.testResolver,
		Want:        want,
		Concurrency: concurrency,
		Pace:        discovery.Pace.Build(),
		History:     history,
		Cache:       h.cache,
		HistoryKey:  h.historyKey(),
		OnFirst:     h.setReady,
		OnNone:      func() { h.ready.set(stateFailed) },
	})
}

// testPoll asks the server for a packet through one resolver, as an idle tunnel does, under a name as
// long as the tunnel's longest. It costs two or three queries, and most resolvers that do not carry
// the tunnel fail here.
func (h *Outbound) testPoll(ctx context.Context, address string) error {
	// The server holds an idle poll for a second, or until the next one comes. Google answers
	// SERVFAIL for a held one once it knows the server as a fast one, so there are at least two.
	queries, err := pollQueries(h.options)
	if err != nil {
		return err
	}
	record := queries[0].Question[0].Qtype
	var polls [][]byte
	for _, query := range queries {
		wire, err := query.Pack()
		if err != nil {
			return err
		}
		polls = append(polls, wire)
	}
	return dnspool.TunnelProbe(ctx, h.logger, address, polls, func(wire []byte) error {
		answer := new(mDNS.Msg)
		if err := answer.Unpack(wire); err != nil {
			return err
		}
		for _, rr := range answer.Answer {
			if answer.Rcode == mDNS.RcodeSuccess && rr.Header().Rrtype == record {
				return nil
			}
		}
		return E.New("no answer of the tunnel's server: ", mDNS.RcodeToString[answer.Rcode])
	}, h.options.DialerOptions)
}

// pollNames is how many names a probe asks for: two (see testPoll), and three with the types A and
// NS. VayDNS's servers since v0.4.0 answer those with data only to a client that asked for three
// names, and that a moment later, because resolvers ask for these types by themselves; the probe
// sends its queries again after a second.
func pollNames(record uint16) int {
	if record == mDNS.TypeA || record == mDNS.TypeNS {
		return 3
	}
	return 2
}

// pollQueries is the queries of a new client without a packet for the server.
//
// Their names are as long as the tunnel's longest. Where the server looks for the packet, there is
// the length of one that does not fit, so it takes none. Behind it is a whole KCP packet: servers
// since v0.4.0 answer other types than TXT with data only when the name has one somewhere, as those
// of clients have.
func pollQueries(options option.DnsttOptions) ([]*mDNS.Msg, error) {
	server, err := newTunnelServer(options)
	if err != nil {
		return nil, err
	}
	record := mDNS.TypeTXT // the only one of dnstt
	if !options.DnsttCompat {
		if record, err = dns.ParseRecordType(strings.TrimSpace(options.RecordType)); err != nil {
			return nil, err
		}
	}
	// A server takes client IDs of 2 bytes (the default before v0.3.0), of 4, or of both: the name
	// has the length that does not fit in both places. DNSTT's are 8.
	idSize, nameLen := 2, dnstt.DefaultMaxQnameLen
	if options.DnsttCompat {
		idSize, nameLen = 8, 253
	} else if server.ClientIDSize > 0 {
		idSize = server.ClientIDSize
	}
	if server.MaxQnameLen > 0 {
		nameLen = server.MaxQnameLen
	}
	const noPacket = 223 // the length of a packet that is not there: the server leaves the rest
	clientID := make([]byte, idSize)
	_, _ = rand.Read(clientID)
	domain := strings.Trim(strings.TrimSpace(options.Domain), ".") + "."
	var queries []*mDNS.Msg
	for range pollNames(record) {
		payload := make([]byte, max(dnstt.DNSNameCapacity(server.Addr, nameLen, server.MaxNumLabels), idSize+1))
		_, _ = rand.Read(payload)
		copy(payload, clientID)
		payload[idSize] = noPacket
		if packet := payload[idSize+1:]; !options.DnsttCompat && len(packet) > kcp.IKCP_OVERHEAD {
			packet[0] = byte(len(packet) - 1)
			packet = packet[1:]
			packet[0] = noPacket // in the conversation's number, the place for IDs of 4 bytes
			packet[4] = kcp.IKCP_CMD_WINS
			binary.LittleEndian.PutUint32(packet[kcp.IKCP_OVERHEAD-4:], uint32(len(packet)-kcp.IKCP_OVERHEAD))
		}
		encoded := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(payload))
		var name strings.Builder
		for len(encoded) > 0 {
			label := encoded[:min(len(encoded), 63)]
			encoded = encoded[len(label):]
			name.WriteString(label + ".")
		}
		name.WriteString(domain)
		query := new(mDNS.Msg)
		query.SetQuestion(name.String(), record)
		query.SetEdns0(4096, false)
		queries = append(queries, query)
	}
	return queries, nil
}

// testTunnel makes a tunnel to the server through one resolver, over a pool of its own.
func (h *Outbound) testTunnel(address string) error {
	options := poolOptions(h.options)
	dial, err := dnspool.DialFunc(h.ctx, h.options.DialerOptions, options.QueriesPerSocket)
	if err != nil {
		return err
	}
	options.FailFast = true
	pool, err := dnspool.StartPool(h.logger, h.Tag()+" test", options, dial)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err = pool.Add(address); err != nil {
		return err
	}
	resolver := poolResolver(h.options, pool.Addr())
	resolver.UDPWorkers = testWorkers
	tunnel, err := h.createDnsttTunnel([]dnstt.Resolver{resolver})
	if err != nil {
		return err
	}
	defer tunnel.Close()
	conn, err := tunnel.Dial(h.ctx)
	if err != nil {
		return E.Cause(err, "open a stream")
	}
	return conn.Close()
}

// resolversInUse is how many resolvers carry the tunnel.
func (h *Outbound) resolversInUse() int {
	if h.pool != nil {
		return len(h.pool.Manager().Resolvers())
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.resolvers)
}
