package dns

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type lifetimeTransport struct {
	adapter.DNSTransport
	lifetime time.Duration
	queries  int
	during   func()
	address  *string // 192.0.2.1 when nil
	fail     bool
}

func (t *lifetimeTransport) Tag() string { return "lifetime" }

func (t *lifetimeTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	t.queries++
	if t.during != nil {
		t.during()
	}
	if t.fail {
		return nil, errors.New("silent")
	}
	if t.lifetime > 0 {
		KeepAnswerFor(ctx, t.lifetime)
	}
	address := "192.0.2.1"
	if t.address != nil {
		address = *t.address
	}
	return FixedResponse(message.Id, message.Question[0], []netip.Addr{netip.MustParseAddr(address)}, 60), nil
}

// With disable_expire an answer stays until the cache is cleared, except one its transport bounded.
func TestH_KeepAnswerFor(t *testing.T) {
	for _, bounded := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			client := NewClient(ClientOptions{Context: t.Context(), DisableExpire: true})
			client.Start()
			transport := &lifetimeTransport{}
			if bounded {
				transport.lifetime = 5 * time.Minute
			}
			ask := func() {
				_, err := client.Exchange(t.Context(), transport, dedupQuestion(1), adapter.DNSQueryOptions{}, nil)
				require.NoError(t, err)
			}
			ask()
			time.Sleep(4 * time.Minute) // past the TTL of the record
			ask()
			require.Equal(t, 1, transport.queries, "kept, bounded=%v", bounded)
			time.Sleep(2 * time.Minute)
			ask()
			synctest.Wait() // it is asked for again in the background
			if bounded {
				require.Equal(t, 2, transport.queries)
			} else {
				require.Equal(t, 1, transport.queries)
			}
		})
	}
}

// A bounded answer holds on the network it came from: the one a hotel's login page gave is not used on
// the next network, nor kept when the network changed while it was asked for. Others stay.
func TestH_KeepAnswerForNetworkChange(t *testing.T) {
	for _, bounded := range []bool{false, true} {
		client := NewClient(ClientOptions{Context: t.Context(), DisableExpire: true})
		client.Start()
		router := &Router{client: client, transport: noTransports{}}
		transport := &lifetimeTransport{}
		want := 1
		if bounded {
			transport.lifetime = 5 * time.Minute
			want = 3
		}
		ask := func() {
			_, err := client.Exchange(t.Context(), transport, dedupQuestion(1), adapter.DNSQueryOptions{}, nil)
			require.NoError(t, err)
		}
		ask()
		router.ResetNetwork()
		transport.during = router.ResetNetwork
		ask()
		transport.during = nil
		ask()
		require.Equal(t, want, transport.queries, "bounded=%v", bounded)
		ask()
		require.Equal(t, want, transport.queries, "kept on this network")
	}
}

type noTransports struct{ adapter.DNSTransportManager }

func (noTransports) Transports() []adapter.DNSTransport { return nil }

// An answer that costs the silence of other servers, whose lifetime is over, is used while it is asked for
// again: the connections waited for the address of their server every five minutes (hiddify-app #3128). What
// is found then takes its place, whichever server gave it.
func TestH_BoundedAnswerUsedWhileAskedAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := NewClient(ClientOptions{Context: t.Context(), DisableExpire: true})
		client.Start()
		address := "192.0.2.1"
		transport := &lifetimeTransport{lifetime: 5 * time.Minute, address: &address, during: func() { time.Sleep(3 * time.Second) }}
		ask := func() (string, time.Duration) {
			start := time.Now()
			response, err := client.Exchange(t.Context(), transport, dedupQuestion(1), adapter.DNSQueryOptions{}, nil)
			require.NoError(t, err)
			return response.Answer[0].(*mDNS.A).A.String(), time.Since(start)
		}
		pass := func(by time.Duration) {
			time.Sleep(by)
			synctest.Wait() // the query in the background is over
		}
		expect := func(want string, wait time.Duration, queries int, why string) {
			got, took := ask()
			require.Equal(t, want, got, why)
			require.Equal(t, wait, took, why)
			synctest.Wait() // the query in the background has started, if there is one
			require.Equal(t, queries, transport.queries, why)
		}
		expect("192.0.2.1", 3*time.Second, 1, "the first one waits")
		pass(6 * time.Minute)
		address = "192.0.2.2"
		expect("192.0.2.1", 0, 2, "used while it is asked for again")
		expect("192.0.2.1", 0, 2, "and asked for once")
		pass(4 * time.Second)
		expect("192.0.2.2", 0, 2, "the new one took its place")

		pass(6 * time.Minute)
		transport.fail = true
		expect("192.0.2.2", 0, 3, "no server answers now")
		pass(4 * time.Second)
		expect("192.0.2.2", 0, 4, "so it is asked for at the next lookup")
		pass(4 * time.Second)

		transport.fail, transport.lifetime, address = false, 0, "192.0.2.3"
		expect("192.0.2.2", 0, 5, "another server answers now")
		pass(4 * time.Second)
		expect("192.0.2.3", 0, 5, "its answer stays, as any with disable_expire")
		pass(24 * time.Hour)
		expect("192.0.2.3", 0, 5, "for good")
		require.Empty(t, client.bounded.kept)
	})
}

// One not looked up for long is asked for first, and so is every one without disable_expire and optimistic.
func TestH_BoundedAnswerTooOld(t *testing.T) {
	for _, c := range []struct {
		options ClientOptions
		after   time.Duration
		wait    time.Duration
	}{
		{ClientOptions{DisableExpire: true}, time.Hour, 0},
		{ClientOptions{DisableExpire: true}, 2 * time.Hour, 3 * time.Second},
		{ClientOptions{OptimisticTimeout: time.Hour}, 6 * time.Minute, 0},
		{ClientOptions{}, 6 * time.Minute, 3 * time.Second},
	} {
		synctest.Test(t, func(t *testing.T) {
			c.options.Context = t.Context()
			client := NewClient(c.options)
			client.Start()
			transport := &lifetimeTransport{lifetime: 5 * time.Minute, during: func() { time.Sleep(3 * time.Second) }}
			ask := func() time.Duration {
				start := time.Now()
				_, err := client.Exchange(t.Context(), transport, dedupQuestion(1), adapter.DNSQueryOptions{}, nil)
				require.NoError(t, err)
				return time.Since(start)
			}
			ask()
			time.Sleep(c.after)
			require.Equal(t, c.wait, ask(), "%+v", c)
			time.Sleep(4 * time.Second)
			require.Zero(t, ask())
			client.ClearCache()
			require.Equal(t, 3*time.Second, ask(), "cleared")
		})
	}
}
