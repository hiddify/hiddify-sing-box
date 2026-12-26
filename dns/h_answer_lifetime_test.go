package dns

import (
	"context"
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
}

func (t *lifetimeTransport) Tag() string { return "lifetime" }

func (t *lifetimeTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	t.queries++
	if t.during != nil {
		t.during()
	}
	if t.lifetime > 0 {
		KeepAnswerFor(ctx, t.lifetime)
	}
	return FixedResponse(message.Id, message.Question[0], []netip.Addr{netip.MustParseAddr("192.0.2.1")}, 60), nil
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
