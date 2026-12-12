package dnspool

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/stretchr/testify/require"
)

// heldResolver answers fast.test at once and held.test after hold, as a DNS tunnel server
// answers data queries at once and holds idle polls.
func heldResolver(t *testing.T, hold time.Duration) string {
	t.Helper()
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if r.Question[0].Name == "held.test." {
			time.Sleep(hold)
		}
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR(r.Question[0].Name + " 0 IN A 192.0.2.1")
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &dns.Server{PacketConn: pc, Handler: handler}
	go server.ActivateAndServe()
	t.Cleanup(func() { server.Shutdown() })
	return pc.LocalAddr().String()
}

func heldThroughPool(t *testing.T, fixed bool) int {
	pool, err := StartPool(log.NewNOPFactory().Logger(), "held", PoolOptions{FixedAttemptTimeout: fixed}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { pool.Close() })
	require.NoError(t, pool.Add(heldResolver(t, 700*time.Millisecond)))
	client := &dns.Client{Net: "udp", Timeout: 4 * time.Second}
	ask := func(name string) int {
		m := new(dns.Msg)
		m.SetQuestion(name, dns.TypeA)
		resp, _, err := client.Exchange(m, pool.Addr())
		if err != nil {
			return -1
		}
		return resp.Rcode
	}
	for range 30 { // the quick answers teach an adaptive timeout their latency
		require.Equal(t, dns.RcodeSuccess, ask("fast.test."))
	}
	return ask("held.test.")
}

// A held answer comes back later than the quick ones by the hold. With the adaptive timeout the
// pool, having timed the quick ones, dropped it as late; with FixedAttemptTimeout it is delivered
// (hiddify-app#2798).
func TestH_PoolFixedAttemptTimeoutDeliversHeldAnswers(t *testing.T) {
	t.Parallel()
	require.Equal(t, dns.RcodeSuccess, heldThroughPool(t, true))
	require.NotEqual(t, dns.RcodeSuccess, heldThroughPool(t, false), "the adaptive timeout no longer drops a held answer: the option may be moot")
}
