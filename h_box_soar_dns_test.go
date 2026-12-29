package box_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/getlantern/soar"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// A name can be looked up through a Soar tunnel as soon as it has started, with no app that connects by
// address first. The DNS group asks no server behind a proxy that is not ready, and the tunnel was ready
// only once a connection had opened its session: only the proxy's test did, after half a minute
// (hiddify-app#3136).
func TestH_SoarLookupOpensTheTunnel(t *testing.T) {
	const zone = "t.example.com"
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	dnsPort := strconv.Itoa(hStartDNS(t))
	authority, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		soar.Serve(ctx, authority, soar.ServerConfig{Zone: zone, PrivateKey: privateKey, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp", "127.0.0.1:"+dnsPort)
		}})
	}()
	t.Cleanup(func() { cancel(); authority.Close(); <-done })

	for name, smartPool := range map[string]string{"smart pool": "true", "resolvers as paths": "false"} {
		t.Run(name, func(t *testing.T) {
			listenPort := hFreeTCPPort(t)
			hStartInteropBox(t, `{
				"log": {"disabled": true},
				"dns": {"servers": [
					{"type": "tcp", "tag": "remote", "server": "192.0.2.1", "detour": "select"},
					{"type": "group", "tag": "group", "mode": "sequential", "servers": ["remote"]}], "final": "group"},
				"inbounds": [{"type": "direct", "tag": "dns-in", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(listenPort)+`}],
				"route": {"rules": [{"inbound": "dns-in", "action": "hijack-dns"}], "default_domain_resolver": "group", "final": "select"},
				"outbounds": [
					{"type": "selector", "tag": "select", "outbounds": ["soar"]},
					{"type": "soar", "tag": "soar", "domain": "`+zone+`", "public_key": "`+base64.StdEncoding.EncodeToString(publicKey)+`",
						"resolvers": ["`+authority.LocalAddr().String()+`"], "smart_pool": `+smartPool+`}]
			}`, nil)
			require.Eventually(t, func() bool {
				client := mDNS.Client{Timeout: 2 * time.Second}
				response, _, err := client.Exchange(new(mDNS.Msg).SetQuestion("host.example.com.", mDNS.TypeA), "127.0.0.1:"+strconv.Itoa(listenPort))
				return err == nil && len(response.Answer) == 1
			}, 5*time.Second, 100*time.Millisecond)
		})
	}
}
