package tls

import (
	"context"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/dns"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
)

// echConfigMaxAge is the longest an ECH config fetched by DNS is used before it is fetched again.
// Servers rotate their ECH keys (Cloudflare every hour or two), and a DNS config may stretch every
// TTL (Hiddify rewrites them to a day), so a config kept by the record's TTL went stale and every
// handshake with it failed until the cache expired (hiddify-app#2539).
const echConfigMaxAge = 10 * time.Minute

// echQueryOptions is the query of an ECH config: through the given resolver, but never answered
// from the DNS cache, so the answer is the server's current one.
func echQueryOptions(options adapter.DNSQueryOptions) adapter.DNSQueryOptions {
	options.DisableCache = true
	return options
}

// echConfigTTL is how long a fetched ECH config is kept: the record's TTL, at most echConfigMaxAge.
func echConfigTTL(ttl uint32) time.Duration {
	return min(time.Duration(ttl)*time.Second, echConfigMaxAge)
}

// hQueryECHConfigList fetches the ECH config list of queryServerName. It asks the direct resolver
// first: the outbound's domain_resolver, else route.default_domain_resolver, which never waits on
// the proxy that needs the config. When that fails, or answers without an ECH config (a censoring
// network may drop or strip HTTPS records), it asks the remote resolver: the DNS final server.
func (s *ECHClientConfig) hQueryECHConfigList(ctx context.Context, queryServerName string) ([]byte, time.Duration, error) {
	var errors []error
	directOptions, err := dialer.NewDNSQueryOptions(s.ctx, s.domainResolver, true)
	if err == nil {
		configList, ttl, err := s.exchangeECHConfigList(ctx, queryServerName, directOptions)
		if err == nil {
			return configList, ttl, nil
		}
		errors = append(errors, E.Cause(err, "direct resolver"))
	} else {
		errors = append(errors, E.Cause(err, "direct resolver"))
	}
	if remoteOptions, loaded := s.echRemoteQueryOptions(directOptions); loaded {
		configList, ttl, err := s.exchangeECHConfigList(ctx, queryServerName, remoteOptions)
		if err == nil {
			return configList, ttl, nil
		}
		errors = append(errors, E.Cause(err, "remote resolver"))
	}
	return nil, 0, E.Cause(E.Errors(errors...), "fetch ECH config list for ", queryServerName)
}

// echRemoteQueryOptions is the query through the DNS final server, unless that is the direct
// resolver already asked.
func (s *ECHClientConfig) echRemoteQueryOptions(directOptions adapter.DNSQueryOptions) (adapter.DNSQueryOptions, bool) {
	transportManager := service.FromContext[adapter.DNSTransportManager](s.ctx)
	if transportManager == nil {
		return adapter.DNSQueryOptions{}, false
	}
	remote := transportManager.Default()
	if remote == nil || directOptions.Transport != nil && remote.Tag() == directOptions.Transport.Tag() {
		return adapter.DNSQueryOptions{}, false
	}
	return adapter.DNSQueryOptions{Transport: remote, DisableReverseMapping: true}, true
}

func (s *ECHClientConfig) exchangeECHConfigList(ctx context.Context, queryServerName string, queryOptions adapter.DNSQueryOptions) ([]byte, time.Duration, error) {
	message := &mDNS.Msg{
		MsgHdr: mDNS.MsgHdr{
			RecursionDesired: true,
		},
		Question: []mDNS.Question{
			{
				Name:   mDNS.Fqdn(queryServerName),
				Qtype:  mDNS.TypeHTTPS,
				Qclass: mDNS.ClassINET,
			},
		},
	}
	response, err := s.dnsRouter.Exchange(ctx, message, echQueryOptions(queryOptions))
	if err != nil {
		return nil, 0, err
	}
	if response.Rcode != mDNS.RcodeSuccess {
		return nil, 0, dns.RcodeError(response.Rcode)
	}
	for _, rr := range response.Answer {
		record, isHTTPS := rr.(*mDNS.HTTPS)
		if !isHTTPS {
			continue
		}
		for _, value := range record.Value {
			echConfig, isECHConfig := value.(*mDNS.SVCBECHConfig)
			if isECHConfig && len(echConfig.ECH) > 0 {
				return echConfig.ECH, echConfigTTL(rr.Header().Ttl), nil
			}
		}
	}
	return nil, 0, E.New("no ECH config found in DNS records")
}
