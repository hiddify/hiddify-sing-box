package box_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func hTestDNS(t *testing.T, ip string, down *atomic.Bool) int {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	s := &mDNS.Server{PacketConn: pc, Handler: mDNS.HandlerFunc(func(w mDNS.ResponseWriter, r *mDNS.Msg) {
		m := new(mDNS.Msg).SetReply(r)
		if down.Load() {
			m.Rcode = mDNS.RcodeServerFailure
		} else if r.Question[0].Qtype == mDNS.TypeA {
			m.Answer = []mDNS.RR{&mDNS.A{Hdr: mDNS.RR_Header{Name: r.Question[0].Name, Rrtype: 1, Class: 1, Ttl: 60}, A: net.ParseIP(ip)}}
		}
		_ = w.WriteMsg(m)
	})}
	go s.ActivateAndServe()
	t.Cleanup(func() { s.Shutdown() })
	return pc.LocalAddr().(*net.UDPAddr).Port
}

// The shape v2/config builds: a sequential remote group, disable_expire, rewrite_ttl of a day.
func TestH_HotReloadOfDNSServersClearsTheCache(t *testing.T) {
	var filterDown, never atomic.Bool
	filterDown.Store(true)
	filter, public := hTestDNS(t, "10.1.1.1", &filterDown), hTestDNS(t, "10.2.2.2", &never)
	config := func(only bool) string {
		members, extra := `"dns-remote","dns-remote-group-1"`, fmt.Sprintf(`,{"type":"udp","tag":"dns-remote-group-1","server":"127.0.0.1","server_port":%d}`, public)
		if only {
			members, extra = `"dns-remote"`, ""
		}
		return fmt.Sprintf(`{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"direct"}],
		"dns":{"disable_expire":true,"final":"dns-remote-group","servers":[
		 {"type":"udp","tag":"dns-remote","server":"127.0.0.1","server_port":%d},
		 {"type":"group","tag":"dns-remote-group","mode":"sequential","servers":[%s]}%s],
		 "rules":[{"action":"route","server":"dns-remote-group","rewrite_ttl":86400}]}}`, filter, members, extra)
	}
	ctx := include.Context(context.Background())
	instance, err := box.New(box.Options{Context: ctx, Options: hParseOptions(t, ctx, config(false))})
	require.NoError(t, err)
	t.Cleanup(func() { instance.Close() })
	require.NoError(t, instance.Start())
	router := service.FromContext[adapter.DNSRouter](ctx)
	look := func() []netip.Addr {
		a, err := router.Lookup(context.Background(), "ads.example.com", adapter.DNSQueryOptions{})
		require.NoError(t, err)
		return a
	}
	require.Equal(t, "10.2.2.2", look()[0].String()) // the user's server failed once: the public one answered
	filterDown.Store(false)
	next := hParseOptions(t, ctx, config(true))
	_, err = instance.HotReloadWithResult(ctx, &next)
	require.NoError(t, err)
	require.Equal(t, "10.1.1.1", look()[0].String(), "after 'only your remote DNS' was turned on, the public server's answer is still served")
}
