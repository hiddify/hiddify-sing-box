package ipinfo

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// toServer dials server whatever the destination: the providers' hosts are reached through it.
type toServer struct{ address string }

func (d toServer) DialContext(ctx context.Context, network string, _ M.Socksaddr) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, "tcp", d.address)
}

func (toServer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

var _ N.Dialer = toServer{}

func withLookupProviders(t *testing.T, providers []func(string) Provider) {
	saved := lookupProviders
	lookupProviders = providers
	t.Cleanup(func() { lookupProviders = saved })
}

// TestH_LookupIPAsksAboutTheGivenIP: the provider is asked about the server's IP, in its URL,
// through the detour, and its answer becomes that IP's info.
func TestH_LookupIPAsksAboutTheGivenIP(t *testing.T) {
	var asked string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.Path
		w.Write([]byte(`{"ip":"2.2.2.2","country_code":"se","connection":{"org":"Example AB"}}`))
	}))
	defer server.Close()
	withLookupProviders(t, []func(string) Provider{
		func(ip string) Provider { return &IpWhoIsProvider{BaseProvider{URL: "http://ipwho.is/" + ip}} },
	})
	info, err := LookupIP(log.NewNOPFactory().Logger(), context.Background(), toServer{server.Listener.Addr().String()}, netip.MustParseAddr("2.2.2.2"))
	if err != nil {
		t.Fatal(err)
	}
	if asked != "/2.2.2.2" {
		t.Fatalf("asked %q, want /2.2.2.2", asked)
	}
	if info.CountryCode != "SE" || info.IP != "2.2.2.2" || info.Org != "Example AB" {
		t.Fatalf("info %+v", info)
	}
}

// TestH_LookupIPRejectsAnswersAboutAnotherIP: a provider that answers for the address the request
// comes from (the exit), not for the IP asked about, is no answer; the next one is asked.
func TestH_LookupIPRejectsAnswersAboutAnotherIP(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/wrong/") {
			w.Write([]byte(`{"ip":"9.9.9.9","country":"GB"}`))
			return
		}
		w.Write([]byte(`{"ip":"2.2.2.2","country":"NL"}`))
	}))
	defer server.Close()
	withLookupProviders(t, []func(string) Provider{
		func(ip string) Provider { return &CountryIsProvider{BaseProvider{URL: "http://a/wrong/" + ip}} },
		func(ip string) Provider { return &CountryIsProvider{BaseProvider{URL: "http://a/right/" + ip}} },
	})
	for range 8 { // from a random provider: both orders
		info, err := LookupIP(log.NewNOPFactory().Logger(), context.Background(), toServer{server.Listener.Addr().String()}, netip.MustParseAddr("2.2.2.2"))
		if err != nil {
			t.Fatal(err)
		}
		if info.CountryCode != "NL" {
			t.Fatalf("country %q, want NL: the answer about 9.9.9.9 was taken", info.CountryCode)
		}
	}
}

func TestH_LookupIPFailsWithoutCountry(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ip":"2.2.2.2"}`))
	}))
	defer server.Close()
	withLookupProviders(t, []func(string) Provider{
		func(ip string) Provider { return &CountryIsProvider{BaseProvider{URL: "http://a/" + ip}} },
	})
	if _, err := LookupIP(log.NewNOPFactory().Logger(), context.Background(), toServer{server.Listener.Addr().String()}, netip.MustParseAddr("2.2.2.2")); err == nil {
		t.Fatal("an answer without a country was taken")
	}
}
