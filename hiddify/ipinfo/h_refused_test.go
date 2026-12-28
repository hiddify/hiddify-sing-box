package ipinfo

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/log"

	"github.com/stretchr/testify/require"
)

// A service that refuses with status 200 has not answered: the next one is asked.
func TestH_GetIpInfoRefusedWithStatus200(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/right"):
			w.Write([]byte(`{"ip":"2.2.2.2","country":"NL"}`))
		case strings.HasPrefix(r.URL.Path, "/whois"):
			w.Write([]byte(`{"success":false,"message":"limit reached"}`))
		default:
			w.Write([]byte(`{"status":"fail","message":"private range"}`))
		}
	}))
	t.Cleanup(server.Close)
	detour := toServer{server.Listener.Addr().String()}
	refusals := []Provider{&IpWhoIsProvider{BaseProvider{URL: "http://a/whois"}}, &IpApiProvider{BaseProvider{URL: "http://a/api"}}}
	withProviders(t, refusals, []Provider{countryIs("right")})
	info, _, err := GetIpInfo(log.NewNOPFactory().Logger(), lookupCtx(t), detour)
	require.NoError(t, err)
	require.Equal(t, "2.2.2.2", info.IP)

	withProviders(t, refusals, refusals)
	_, _, err = GetIpInfo(log.NewNOPFactory().Logger(), lookupCtx(t), detour)
	require.ErrorContains(t, err, "no ip in the answer")
}

// An answer without an end is given up early, and does not fill the memory.
func TestH_IpInfoAnswerIsLimited(t *testing.T) {
	ended := make(chan int, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chunk := []byte(strings.Repeat(" ", 32<<10))
		sent := 0
		for sent < 64<<20 && r.Context().Err() == nil {
			n, err := w.Write(chunk)
			sent += n
			if err != nil {
				break
			}
		}
		ended <- sent
	}))
	t.Cleanup(server.Close)
	provider := &BaseProvider{URL: "http://a/"}
	body, _, err := provider.fetchBody(t.Context(), toServer{server.Listener.Addr().String()})
	require.NoError(t, err)
	require.LessOrEqual(t, len(body), maxAnswer)
	require.Less(t, <-ended, 64<<20)
}
