package transport

import (
	"context"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// hNoData answers NOERROR with no record and the zone's SOA, as a resolver does for the AAAA
// query of a domain without IPv6, after the CNAMEs given.
func hNoData(cnames ...string) func(context.Context, *mDNS.Msg) (*mDNS.Msg, error) {
	return func(_ context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
		response := new(mDNS.Msg).SetReply(message)
		name := "example.com."
		for _, target := range cnames {
			response.Answer = append(response.Answer, &mDNS.CNAME{Hdr: mDNS.RR_Header{Name: name, Rrtype: mDNS.TypeCNAME, Class: mDNS.ClassINET, Ttl: 60}, Target: target})
			name = target
		}
		response.Ns = []mDNS.RR{&mDNS.SOA{
			Hdr: mDNS.RR_Header{Name: "example.com.", Rrtype: mDNS.TypeSOA, Class: mDNS.ClassINET, Ttl: 3600},
			Ns:  "ns1.example.com.", Mbox: "admin.example.com.", Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, Minttl: 300,
		}}
		return response, nil
	}
}

func hExchangeAAAA(t *testing.T, group *GroupTransport, timeout time.Duration) (*mDNS.Msg, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return group.Exchange(ctx, new(mDNS.Msg).SetQuestion("example.com.", mDNS.TypeAAAA))
}

// hiddify-app#2887: the AAAA query of a site without IPv6 got a NODATA answer from the first
// direct server at once, but the group kept asking every other server, several of them blocked,
// and answered only after about 8 s, so every new site behind the direct DNS loaded slowly.
func TestH_GroupNoDataIsAnAnswer(t *testing.T) {
	for _, mode := range []string{C.DNSGroupModeSequential, C.DNSGroupModeParallel, C.DNSGroupModeStable, C.DNSGroupModeFastest} {
		for _, cnames := range [][]string{nil, {"cdn.example.net."}} {
			first := hMember("first", hNoData(cnames...))
			blocked := hMember("blocked", hDelayed(50*time.Millisecond, hHang))
			group := hModeGroup(t, mode, first, blocked)
			start := time.Now()
			response, err := hExchangeAAAA(t, group, 2*time.Second)
			require.NoError(t, err, mode)
			require.Equal(t, mDNS.RcodeSuccess, response.Rcode, mode)
			require.Empty(t, hAnswerIPs(response), mode)
			require.Less(t, time.Since(start), time.Second, "%s: a NODATA answer ends the query", mode)
			if mode == C.DNSGroupModeSequential {
				require.EqualValues(t, 0, blocked.calls.Load(), "the servers behind a NODATA answer are not asked")
				require.Equal(t, 1, group.sequential.score("first"))
			}
		}
	}
}

// An address still beats a NODATA answer in a parallel group, and a NODATA answer that
// ignore_ranges emptied is still a failure.
func TestH_GroupNoDataLimits(t *testing.T) {
	// an empty NOERROR without SOA proves nothing: it stays a fallback
	bare := hMember("bare", hReply())
	answered := hMember("answered", hReply("2001:db8::1"))
	group := hNewGroup(t, option.GroupDNSServerOptions{Mode: C.DNSGroupModeSequential}, bare, answered)
	response, err := hExchangeAAAA(t, group, 2*time.Second)
	require.NoError(t, err)
	require.Equal(t, []string{"2001:db8::1"}, hAnswerIPs(response))

	// NXDOMAIN with a SOA stays a fallback too
	nx := hMember("nx", func(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
		response, _ := hNoData()(ctx, message)
		response.Rcode = mDNS.RcodeNameError
		return response, nil
	})
	answered = hMember("answered", hReply("2001:db8::2"))
	group = hNewGroup(t, option.GroupDNSServerOptions{Mode: C.DNSGroupModeSequential}, nx, answered)
	response, err = hExchangeAAAA(t, group, 2*time.Second)
	require.NoError(t, err)
	require.Equal(t, []string{"2001:db8::2"}, hAnswerIPs(response))

	// a poisoned AAAA with a SOA, emptied by ignore_ranges, is a failure
	poisoned := hMember("poisoned", func(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
		response, _ := hReply("2001:4188:2:600:10:10:34:36")(ctx, message)
		soa, _ := hNoData()(ctx, message)
		response.Ns = soa.Ns
		return response, nil
	})
	answered = hMember("answered", hReply("2001:db8::3"))
	group = hNewGroup(t, option.GroupDNSServerOptions{Mode: C.DNSGroupModeSequential, IgnoreRanges: hPrefixes("2001:4188:2:600:10:10:34:0/120")}, poisoned, answered)
	response, err = hExchangeAAAA(t, group, 2*time.Second)
	require.NoError(t, err)
	require.Equal(t, []string{"2001:db8::3"}, hAnswerIPs(response))
}
