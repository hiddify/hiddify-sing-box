//go:build with_openvpn

package box_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	ovpn "github.com/sagernet/sing-openvpn"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

type hOpenVPNQueue func(buffers []*buf.Buffer)

func (q hOpenVPNQueue) WriteBuffers(buffers []*buf.Buffer) { q(buffers) }
func (q hOpenVPNQueue) Close() error                       { return nil }

// hSelfSigned is a certificate that is its own authority, for a server.
func hSelfSigned(t *testing.T) (certificate, key string) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "server"}, DNSNames: []string{"server"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}

// A server that allows an account one session refuses a second login while it counts the first. With
// explicit_exit_notify the client a hot reload replaces tells it goodbye, before the new one logs in.
func TestH_HotReloadOpenVPNExitNotify(t *testing.T) {
	certificate, key := hSelfSigned(t)
	port := hFreeUDPPort(t)
	var server *ovpn.Server
	var logins, refused atomic.Int32
	server, err := ovpn.NewServer(ovpn.ServerOptions{
		Context:   context.Background(),
		Mode:      ovpn.ModeTLS,
		Transport: ovpn.ServerTransportOptions{ListenAddress: fmt.Sprint("127.0.0.1:", port), Protocol: "udp"},
		Tunnel: ovpn.ServerTunnelOptions{
			AddressPools: []netip.Prefix{netip.MustParsePrefix("10.8.0.0/24")}, Topology: "subnet",
		},
		TLS: ovpn.ServerTLSOptions{
			CertificateAuthority: ovpn.Material{Content: []byte(certificate)},
			Certificate:          ovpn.Material{Content: []byte(certificate)}, Key: ovpn.Material{Content: []byte(key)},
			VerifyClientCertificate: "none",
		},
		Authentication: ovpn.ServerAuthenticationOptions{Authenticator: func(context.Context, string, string) error {
			logins.Add(1)
			for host := 2; host < 10; host++ {
				if server.AuthenticatedUsername(netip.AddrFrom4([4]byte{10, 8, 0, byte(host)})) != "" {
					refused.Add(1)
					return ovpn.ErrAuthenticationFailed
				}
			}
			return nil
		}},
		NewOutboundQueue: func(write func(buffers []*buf.Buffer)) ovpn.OutboundQueue { return hOpenVPNQueue(write) },
	})
	require.NoError(t, err)
	require.NoError(t, server.Start())
	defer server.Close()

	config := func(mtu int) string {
		trusted, err := json.Marshal(strings.Split(strings.TrimSpace(certificate), "\n"))
		require.NoError(t, err)
		return fmt.Sprintf(`{
			"log": {"disabled": true},
			"endpoints": [{
				"type": "openvpn-client", "tag": "vpn", "server": "127.0.0.1", "server_port": %d, "network": "udp",
				"username": "user", "password": "pass", "auth_refused_grace": "-1s", "explicit_exit_notify": 1,
				"mtu": %d, "tls": {"certificate": %s}
			}],
			"outbounds": [{"type": "selector", "tag": "select", "outbounds": ["vpn"]}]
		}`, port, mtu, trusted)
	}
	ctx := include.Context(context.Background())
	instance, err := box.New(box.Options{Context: ctx, Options: hParseOptions(t, ctx, config(1500))})
	require.NoError(t, err)
	t.Cleanup(func() { instance.Close() })
	require.NoError(t, instance.Start())
	waitReady := func() {
		t.Helper()
		require.Eventually(t, func() bool {
			endpoint, loaded := instance.Outbound().Outbound("vpn")
			require.True(t, loaded)
			require.NoError(t, adapter.StatusError(endpoint))
			return endpoint.Status() == adapter.StatusReady
		}, 10*time.Second, 10*time.Millisecond)
	}
	waitReady()

	newOptions := hParseOptions(t, ctx, config(1400))
	require.NoError(t, instance.HotReload(ctx, &newOptions))
	waitReady()
	require.EqualValues(t, 2, logins.Load())
	require.Zero(t, refused.Load(), "the server still had the session of the replaced client")
}
