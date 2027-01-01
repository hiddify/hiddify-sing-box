package monitoring

import (
	"context"
	"errors"
	"net/netip"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/hiddify/ipinfo"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// A proxy has two places: its entry, the server it connects to, and its exit, the address the
// internet sees. They differ for a relay, a tunnel through a CDN, a chain: the exit is in one
// country, the server the user connects to in another. Next to the exit's IP info (IpInfo) the
// monitoring keeps the entry's (ServerIpInfo): the server address of the outbound's options,
// resolved as its dialer resolves it. The request goes through the outbound itself. The IP
// service receives the server address being looked up and sees the exit as the source.

// serverIpInfos is what this run learned of each server IP: many proxies of a profile share a
// server, which is looked up once.
type serverIpInfos struct {
	access sync.Mutex
	byIP   map[netip.Addr]*serverIpInfoLookup
}

type serverIpInfoLookup struct {
	ctx  context.Context // nil once cached
	done chan struct{}
	info *ipinfo.IpInfo // nil when the lookup failed
}

// lookup is the IP info of ip: of an earlier lookup of this run, of one running now, or of
// look, which runs once for all who ask meanwhile. A failed lookup is forgotten, so the next test
// asks again.
func (s *serverIpInfos) lookup(ctx context.Context, ip netip.Addr, look func() *ipinfo.IpInfo) *ipinfo.IpInfo {
	s.access.Lock()
	if ctx.Err() != nil {
		s.access.Unlock()
		return nil
	}
	if s.byIP == nil {
		s.byIP = make(map[netip.Addr]*serverIpInfoLookup)
	}
	if running, found := s.byIP[ip]; found && (running.ctx == nil || running.ctx.Err() == nil) {
		s.access.Unlock()
		select {
		case <-running.done:
			return running.info
		case <-ctx.Done():
			return nil
		}
	}
	running := &serverIpInfoLookup{ctx: ctx, done: make(chan struct{})}
	s.byIP[ip] = running
	s.access.Unlock()

	running.info = look()
	s.access.Lock()
	if ctx.Err() != nil {
		running.info = nil
	}
	if running.info == nil && s.byIP[ip] == running {
		delete(s.byIP, ip)
	}
	running.ctx = nil
	s.access.Unlock()
	close(running.done)
	return running.info
}

// serverIpInfoOf is the IP info of the server the outbound tagged tag connects to, when the
// test has to learn it: nil when it has no single server, the server is not on the internet, the
// lookup failed, or known, of this run, is already about the server's current IP. exit is the
// exit's IP info that the test just looked up; a server that is its own exit needs no lookup.
func (m *OutboundMonitoring) serverIpInfoOf(ctx context.Context, tag string, detour N.Dialer, exit, known *ipinfo.IpInfo, knownFromCache bool) *ipinfo.IpInfo {
	address := adapter.ServerAddress(m.outboundManager, tag)
	if address == "" {
		return nil
	}
	ip, err := netip.ParseAddr(address)
	if err != nil {
		addresses, err := m.resolveServer(ctx, address)
		if err != nil {
			m.logger.Debug("MONITORING server of ", tag, ": ", err)
			return nil
		}
		ip = addresses[0]
		// a domain with several addresses answers them in a changing order: the one this run
		// already looked up stays, and is not swapped for another at every test
		if known != nil && !knownFromCache {
			for _, resolved := range addresses {
				if resolved.Unmap().String() == known.IP {
					return nil
				}
			}
		}
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return nil // a server on the device or the local network: no country to tell
	}
	if known != nil && !knownFromCache && known.IP == ip.String() {
		return nil
	}
	if exit != nil {
		if exitIP, err := netip.ParseAddr(exit.IP); err == nil && exitIP.Unmap() == ip {
			same := *exit
			return &same
		}
	}
	return m.serverIPs.lookup(ctx, ip, func() *ipinfo.IpInfo {
		info, err := ipinfo.LookupIP(m.logger, ctx, detour, ip)
		if err != nil {
			m.logger.Info("MONITORING server IP info of ", tag, ": ", err)
			return nil
		}
		return info
	})
}

// resolveServer is the addresses of a server's domain, at least one, as the outbound's dialer
// resolves it: with the default domain resolver (dialer.NewDNSQueryOptions). The outbound has
// just connected, so the answer is mostly in the DNS cache.
func (m *OutboundMonitoring) resolveServer(ctx context.Context, domain string) ([]netip.Addr, error) {
	router := service.FromContext[adapter.DNSRouter](m.ctx)
	if router == nil {
		return nil, errors.New("no DNS router")
	}
	options, err := dialer.NewDNSQueryOptions(m.ctx, nil, false)
	if err != nil {
		return nil, err
	}
	addresses, err := router.Lookup(ctx, domain, options)
	if err != nil {
		return nil, err
	}
	if len(addresses) == 0 {
		return nil, errors.New("no address for " + domain)
	}
	return addresses, nil
}

// learnServerIpInfo looks up, apart from the test that just ended, the IP info of the server of
// the outbound tagged tag, and records it when it learns something new. It runs after the test,
// not in it: the ping and the exit's IP show as soon as they are known, and the test's hard limit
// (testHardLimit) does not have to wait for a second lookup. exit is the exit's IP info this test
// looked up, nil when it looked up none.
func (m *OutboundMonitoring) learnServerIpInfo(parent context.Context, tag string, out *outboundState, exit *ipinfo.IpInfo) {
	if parent.Err() != nil || adapter.ServerAddress(m.outboundManager, tag) == "" {
		return // no single server, so nothing to learn: no goroutine and no hold for it
	}
	out.mu.Lock()
	known, knownFromCache := out.history.ServerIpInfo, out.history.ServerIpInfoFromCache
	if exit == nil {
		exit = out.history.IpInfo
	}
	out.mu.Unlock()
	// a lazy outbound stays for the lookup. Held here, while the test still holds it: held only
	// in the goroutine, the test could let it go first, and the lookup would create it again
	release := adapter.AcquireOutbound(m.ctx, out.outbound)
	go func() {
		defer release()
		// as long as the exit's lookup may take: time for a few services that do not answer
		ctx, cancel := context.WithTimeout(parent, ipinfo.LookupTries*m.timeoutFactor(out.outbound)*m.urlTestTimeout)
		defer cancel()
		if ctx.Err() != nil {
			return
		}
		info := m.serverIpInfoOf(ctx, tag, out.outbound, exit, known, knownFromCache)
		if info == nil {
			return
		}
		// the state of now: a hot reload meanwhile gave every outbound a new one (buildRegistry),
		// and what is written to the old one is lost
		state, registered := m.reg().outbounds[tag]
		if !registered || state.outbound != out.outbound {
			return // removed or replaced meanwhile: the answer is about the old one's server
		}
		state.mu.Lock()
		if parent.Err() != nil {
			state.mu.Unlock()
			return
		}
		state.history.ServerIpInfo = info
		state.history.ServerIpInfoFromCache = false
		// under a staged test's early miss the delay is no result yet (applyInterim): the storage
		// gets the server with the result that ends it
		if !state.tentative {
			m.storeHistory(tag, state.history)
		}
		groupTags := state.groupTags
		history := state.history
		state.mu.Unlock()
		m.cacheDirty.Store(true)
		m.logger.Info("MONITORING server of ", tag, ": IP ", info)
		m.emitGroupEvent(groupTags)
		m.keepTopPlaceLearned(tag, out.outbound, history)
	}()
}

// takeIpInfo gives to, the result a group shows, the IP info of the member from: its exit and its
// server together. A group that took the exit of one member and kept the server of another told
// two countries of a proxy that has one.
func takeIpInfo(to, from *adapter.URLTestHistory) {
	to.IpInfo, to.IpInfoFromCache = from.IpInfo, from.IpInfoFromCache
	to.ServerIpInfo, to.ServerIpInfoFromCache = from.ServerIpInfo, from.ServerIpInfoFromCache
}
