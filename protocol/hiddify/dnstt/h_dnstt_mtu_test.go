package dnstt

import (
	"encoding/binary"
	"testing"
	"time"

	dnstt "github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/turbotunnel"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/stretchr/testify/require"
	"github.com/xtaci/kcp-go/v5"
)

// The KCP library is the version VayDNS's go.mod names, whatever else asks for a later one: before
// 5.6.72 it refuses the packets below 50 bytes that a short name has room for (hiddify-app#2810),
// and since 5.7.3 it cuts the ones above 1472 that servers with a high mtu send.
func TestH_DnsttKCPVersion(t *testing.T) {
	packetConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, "")
	defer packetConn.Close()
	conn, err := kcp.NewConn2(turbotunnel.DummyAddr{}, nil, 0, 0, packetConn)
	require.NoError(t, err)
	defer conn.Close()
	require.True(t, conn.SetMtu(25))

	packet := make([]byte, 1500)
	binary.LittleEndian.PutUint32(packet, conn.GetConv())
	packet[4] = kcp.IKCP_CMD_PUSH
	binary.LittleEndian.PutUint32(packet[20:], uint32(len(packet)-kcp.IKCP_OVERHEAD))
	packetConn.QueueIncoming(packet, turbotunnel.DummyAddr{})
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	n, err := conn.Read(make([]byte, len(packet)))
	require.NoError(t, err)
	require.Equal(t, len(packet)-kcp.IKCP_OVERHEAD, n)
}

// Settings that worked before VayDNS 0.4 still do, and one that never can fails the outbound.
func TestH_DnsttTunnelSettings(t *testing.T) {
	keepAlive := badoption.Duration(15 * time.Second)
	for name, mutate := range map[string]func(o *option.DnsttOptions){
		"defaults":                     func(o *option.DnsttOptions) {},
		"dnstt-compat":                 func(o *option.DnsttOptions) { o.DnsttCompat = true },
		"dnstt-compat, short names":    func(o *option.DnsttOptions) { o.DnsttCompat = true; length := 101; o.MaxQnameLen = &length },
		"a keepalive above VayDNS's":   func(o *option.DnsttOptions) { o.KeepAlive = &keepAlive },
		"dnstt-compat and a keepalive": func(o *option.DnsttOptions) { o.DnsttCompat = true; o.KeepAlive = &keepAlive },
	} {
		options := validOptions()
		mutate(&options)
		newTestOutbound(t, options)
		tunnel, err := newTunnel(options, poolResolver(options, "127.0.0.1:53"))
		require.NoError(t, err)
		require.NoError(t, tunnel.Check(), name)
	}
	options := validOptions()
	options.RecordType = "soa"
	_, err := newTunnel(options, dnstt.Resolver{})
	require.NoError(t, err)
	_, err = NewOutbound(t.Context(), nil, nil, "dnstt-out", options)
	require.ErrorContains(t, err, "RecordType")
}
