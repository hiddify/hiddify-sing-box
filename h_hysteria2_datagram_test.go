//go:build with_quic && with_wireguard

package box_test

import (
	"context"
	"crypto/tls"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/quic-go"

	"github.com/stretchr/testify/require"
	"golang.org/x/mod/semver"
)

// Xray's client from v26.5.3 to v26.7.28 loses UDP packets that are larger than a QUIC packet of its, when we announce
// that we take such datagrams.
func TestH_Hysteria2AnnouncesItsDatagrams(t *testing.T) {
	serverTLS, _, _, _ := hHysteria2Certificate(t)
	port := hHysteria2ObfsServer(t, serverTLS, `"up_mbps": 100`)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, "127.0.0.1:"+strconv.Itoa(port), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, &quic.Config{EnableDatagrams: true, InitialPacketSize: 1400})
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	var tooLarge *quic.DatagramTooLargeError
	require.ErrorAs(t, conn.SendDatagram(make([]byte, 1300)), &tooLarge)
	require.LessOrEqual(t, tooLarge.MaxDatagramPayloadSize, int64(1200))
	require.Greater(t, tooLarge.MaxDatagramPayloadSize, int64(1150))
}

// Servers with Xray from v26.5.3 to v26.7.28 lose UDP packets above some 1,390 bytes on their way to a client that
// announces the datagram size of Chrome. Behind a mask, where nobody sees it, ours announces that of Hysteria.
func TestH_XrayHysteria2UDPSizes(t *testing.T) {
	udpEcho := hStartUDPEcho(t)
	for _, binary := range hXrayBinaries(t) {
		version := hXrayVersion(t, binary)
		if semver.Compare("v"+version, "v26.5.3") < 0 {
			continue // joins the pieces of a packet wrong
		}
		for name, mask := range map[string]string{"plain": `"udp": []`, "salamander": `"udp": [{"type": "salamander", "settings": {"password": "obfs-secret"}}]`} {
			t.Run(version+"/"+name, func(t *testing.T) {
				_, clientTLS, certPath, keyPath := hHysteria2Certificate(t)
				port := hFreePort(t)
				hStartXray(t, binary, `{"log": {"loglevel": "warning"}, "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}],
					"inbounds": [{"listen": "127.0.0.1", "port": `+strconv.Itoa(port)+`, "protocol": "hysteria", "settings": {"version": 2},
						"streamSettings": {"network": "hysteria", "security": "tls", "hysteriaSettings": {"version": 2, "auth": "secret"}, "finalmask": {`+mask+`},
							"tlsSettings": {"alpn": ["h3"], "certificates": [{"certificateFile": "`+certPath+`", "keyFile": "`+keyPath+`"}]}}}]}`, 0)
				sizes := hUDPSizes
				if name == "plain" && semver.Compare("v"+version, "v26.9") < 0 {
					sizes = []int{100, 1200, 1250, 1300, 1350, 1380}
				}
				for name, more := range map[string]string{"finalmask": `"finalmask": {` + mask + `}`, "obfs": `"obfs": {"type": "salamander", "password": "obfs-secret"}`} {
					if name == "obfs" && !strings.Contains(mask, "salamander") {
						continue
					}
					socksPort := hHysteria2ObfsClient(t, port, clientTLS, more)
					hShadowQUICUDPEcho(t, socksPort, []int{100}, udpEcho)
					time.Sleep(time.Second) // the server looks for a larger packet size
					hShadowQUICUDPEcho(t, socksPort, sizes, udpEcho)
				}
			})
		}
	}
}
