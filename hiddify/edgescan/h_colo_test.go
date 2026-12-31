package edgescan

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// hColoDialer leads each range to the trace server of its data center; the others are not reached.
type hColoDialer struct {
	N.Dialer
	servers map[string]string // by address range: the server
	dials   atomic.Int32
}

func (d *hColoDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.dials.Add(1)
	server, found := d.servers[coloRange(destination.Addr).String()]
	if !found {
		return nil, errors.New("refused")
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", server)
}

func hColos(t *testing.T, colos map[string]string) *hColoDialer {
	t.Helper()
	urls := TraceURLs
	TraceURLs = []string{"http://trace.test/cdn-cgi/trace"}
	t.Cleanup(func() { TraceURLs = urls })
	dialer := &hColoDialer{servers: map[string]string{}}
	for prefix, colo := range colos {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("fl=1\nip=192.0.2.1\ncolo=" + colo + "\nloc=RU\n"))
		}))
		t.Cleanup(server.Close)
		dialer.servers[prefix] = server.Listener.Addr().String()
	}
	return dialer
}

func hColoFilter(dialer N.Dialer, only, exclude []option.WARPScanColo) *ColoFilter {
	return NewColoFilter(log.NewNOPFactory().Logger(), dialer, &option.WARPScannerOptions{Colos: only, ExcludeColos: exclude})
}

func TestH_ColoFilter(t *testing.T) {
	ctx := context.Background()
	moscow, frankfurt, silent := netip.MustParseAddr("162.159.192.7"), netip.MustParseAddr("188.114.97.7"), netip.MustParseAddr("8.6.112.7")
	dialer := hColos(t, map[string]string{"162.159.192.0/24": "DME", "188.114.97.0/24": "FRA"})

	filter := hColoFilter(dialer, nil, []option.WARPScanColo{"dme"})
	require.False(t, filter.Rejects(moscow), "nobody asked yet")
	require.ErrorContains(t, filter.Check(ctx, moscow), "DME")
	require.True(t, filter.Rejects(moscow.Next()), "the whole range is known")
	require.NoError(t, filter.Check(ctx, frankfurt))
	require.NoError(t, filter.Check(ctx, silent), "unknown is not excluded")

	asked := dialer.dials.Load()
	var wait sync.WaitGroup
	for range 20 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_ = filter.Check(ctx, frankfurt.Next())
		}()
	}
	wait.Wait()
	require.Equal(t, asked, dialer.dials.Load(), "a range is asked once")
	filter.Reset()
	require.False(t, filter.Rejects(moscow), "another network, other routes")

	filter = hColoFilter(dialer, []option.WARPScanColo{"FRA", "DME"}, []option.WARPScanColo{"DME"})
	require.NoError(t, filter.Check(ctx, frankfurt))
	require.Error(t, filter.Check(ctx, moscow), "exclude_colos goes over colos")
	require.ErrorContains(t, filter.Check(ctx, silent), "unknown")

	require.Nil(t, hColoFilter(dialer, nil, nil))
	require.NoError(t, (*ColoFilter)(nil).Check(ctx, moscow))
	require.False(t, (*ColoFilter)(nil).Rejects(moscow))
	(*ColoFilter)(nil).Reset()
}

// A scan takes an endpoint of an allowed data center, also when others answer faster and are known
// (hiddify-app#3203), and does not hold the others' data center against them.
func TestH_ScanColos(t *testing.T) {
	dialer := hColos(t, map[string]string{"162.159.192.0/24": "DME", "188.114.97.0/24": "FRA"})
	book := NewBook()
	known := netip.MustParseAddrPort("162.159.192.7:2408")
	for range 5 {
		book.Success("home", known, time.Millisecond, time.Now())
	}
	score, _ := book.Score("home", known)
	request := Request{
		Options: &option.WARPScannerOptions{
			CIDRs: badoption.Listable[netip.Prefix]{netip.MustParsePrefix("162.159.192.0/24"), netip.MustParsePrefix("188.114.97.0/24")},
			Ports: badoption.Listable[uint16]{2408},
		},
		IPv4: true, Book: book, Network: "home",
		Colos: hColoFilter(dialer, nil, []option.WARPScanColo{"DME"}),
		Probe: func(ctx context.Context, addrPort netip.AddrPort) (time.Duration, error) {
			if addrPort.Addr().As4()[0] == 188 {
				return 50 * time.Millisecond, nil
			}
			return time.Millisecond, nil
		},
	}
	results, err := Scan(context.Background(), log.NewNOPFactory().Logger(), request)
	require.NoError(t, err)
	for _, result := range results {
		require.EqualValues(t, 188, result.AddrPort.Addr().As4()[0])
	}
	after, _ := book.Score("home", known)
	require.Equal(t, score, after)

	request.Colos = hColoFilter(dialer, []option.WARPScanColo{"HEL"}, nil)
	_, err = Scan(context.Background(), log.NewNOPFactory().Logger(), request)
	require.ErrorIs(t, err, ErrUnwantedColo)
}

func TestH_ColoOptions(t *testing.T) {
	var options option.WARPScannerOptions
	require.NoError(t, json.Unmarshal([]byte(`{"colos":"fra","exclude_colos":["DME","Led"]}`), &options))
	require.Equal(t, badoption.Listable[option.WARPScanColo]{"FRA"}, options.Colos)
	require.Equal(t, badoption.Listable[option.WARPScanColo]{"DME", "LED"}, options.ExcludeColos)
	require.Error(t, json.Unmarshal([]byte(`{"exclude_colos":["Moscow"]}`), &options))
	require.Error(t, json.Unmarshal([]byte(`{"colos":["1.1"]}`), &options))
	require.Error(t, (&option.WARPScannerOptions{Colos: []option.WARPScanColo{"FR"}}).Check())
}

// The real ranges answer (HIDDIFY_WARP_E2E=1).
func TestH_ColoLive(t *testing.T) {
	if os.Getenv("HIDDIFY_WARP_E2E") == "" {
		t.Skip("HIDDIFY_WARP_E2E is not set")
	}
	filter := NewColoFilter(log.NewNOPFactory().Logger(), N.SystemDialer, &option.WARPScannerOptions{ExcludeColos: []option.WARPScanColo{"ZZZ"}})
	for _, address := range []string{"162.159.192.77", "162.159.195.200", "188.114.97.4", "162.159.198.2", "8.6.112.5"} {
		answer := filter.ask(context.Background(), netip.MustParseAddr(address))
		<-answer.done
		require.Len(t, answer.colo, 3, address)
		t.Log(address, answer.colo)
	}
}
