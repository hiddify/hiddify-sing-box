package cloudflare

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	sbtls "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/hiddify/ipinfo"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/require"
)

type hStore struct {
	adapter.CertificateStore
	pool *x509.CertPool
}

func (s *hStore) Pool() *x509.CertPool { return s.pool }

type hServerDialer struct{ address string }

func (d *hServerDialer) DialContext(ctx context.Context, network string, _ M.Socksaddr) (net.Conn, error) {
	return new(net.Dialer).DialContext(ctx, network, d.address)
}

func (d *hServerDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

// The API and the lookups of an address trust the box's certificates, not only the system's: an
// Android older than 7.1.1 does not know Let's Encrypt, and WARP could not register there.
func TestH_BoxCertificatesAreTrusted(t *testing.T) {
	for _, host := range []string{"api.cloudflareclient.com", "ip.example.com"} {
		t.Run(host, func(t *testing.T) {
			keyPEM, certPEM, err := sbtls.GenerateCertificate(nil, nil, time.Now, host, time.Now().Add(time.Hour))
			require.NoError(t, err)
			certificate, err := tls.X509KeyPair(certPEM, keyPEM)
			require.NoError(t, err)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"result":{"id":"device"},"ip":"192.0.2.1","country_code":"FR"}`))
			}))
			server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
			server.StartTLS()
			defer server.Close()
			dialer := &hServerDialer{server.Listener.Addr().String()}
			pool := x509.NewCertPool()
			require.True(t, pool.AppendCertsFromPEM(certPEM))
			known := service.ContextWith[adapter.CertificateStore](context.Background(), &hStore{pool: pool})

			ask := func(ctx context.Context) error {
				_, err := NewCloudflareApiDetour(ctx, dialer).GetProfile(ctx, "token", "device")
				return err
			}
			if host == "ip.example.com" {
				ask = func(ctx context.Context) error {
					_, _, err := ipinfo.NewCustomIpApiProvider("https://"+host+"/").GetIPInfo(ctx, dialer)
					return err
				}
			}
			require.NoError(t, ask(known))
			require.ErrorContains(t, ask(context.Background()), "certificate", "an unknown certificate is still refused")
		})
	}
}
