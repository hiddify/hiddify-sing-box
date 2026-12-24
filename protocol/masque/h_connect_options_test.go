package masque

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/hiddify/warpscan"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/masque"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestH_MASQUEConnectOptionsValidate(t *testing.T) {
	require.NoError(t, validateConnectOptions(option.MASQUEOutboundOptions{}))
	require.ErrorContains(t, validateConnectOptions(option.MASQUEOutboundOptions{MASQUEConnectOptions: option.MASQUEConnectOptions{Opener: "noise"}}), "unknown opener")
	require.Error(t, validateConnectOptions(option.MASQUEOutboundOptions{MASQUEConnectOptions: option.MASQUEConnectOptions{DataCheck: &option.MASQUEDataCheckOptions{Enabled: true, Answers: -1}}}))
	// an off data check is not read
	require.NoError(t, validateConnectOptions(option.MASQUEOutboundOptions{MASQUEConnectOptions: option.MASQUEConnectOptions{DataCheck: &option.MASQUEDataCheckOptions{Answers: -1}}}))

	check, err := dataCheckOptions(option.MASQUEOutboundOptions{MASQUEConnectOptions: option.MASQUEConnectOptions{DataCheck: &option.MASQUEDataCheckOptions{Enabled: true}}})
	require.NoError(t, err)
	require.Equal(t, masque.DataCheckOptions{Enabled: true, Timeout: 10 * time.Second, Answers: 2, Resend: 700 * time.Millisecond, Download: 100 * 1024, DownloadIdle: 5 * time.Second}, check)
	check, err = dataCheckOptions(option.MASQUEOutboundOptions{MASQUEConnectOptions: option.MASQUEConnectOptions{DataCheck: &option.MASQUEDataCheckOptions{
		Enabled: true, Timeout: badoption.Duration(time.Second), Answers: 1, Resolvers: []netip.Addr{netip.MustParseAddr("1.1.1.1")},
	}}})
	require.NoError(t, err)
	require.Equal(t, time.Second, check.Timeout)
	require.Equal(t, 1, check.Answers)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, check.Resolvers)

	check, err = dataCheckOptions(option.MASQUEOutboundOptions{MASQUEConnectOptions: option.MASQUEConnectOptions{DataCheck: &option.MASQUEDataCheckOptions{Enabled: true, Download: -1}}})
	require.NoError(t, err)
	require.Zero(t, check.Download)
	require.ErrorContains(t, validateConnectOptions(option.MASQUEOutboundOptions{MASQUEConnectOptions: option.MASQUEConnectOptions{DataCheck: &option.MASQUEDataCheckOptions{
		Enabled: true, DownloadURLs: []string{"example.com/file"},
	}}}), "download_urls")

	require.Zero(t, stallTimeout(option.MASQUEOutboundOptions{}), "a server of the user's own may reach no public resolver")
	warp, err := NewWARPOutbound(context.Background(), log.NewNOPFactory().NewLogger("masque"), "warp", option.MASQUEOutboundOptions{}, &Config{}, M.Socksaddr{}, "")
	require.NoError(t, err)
	require.Equal(t, 6*time.Second, stallTimeout(warp.options))
	require.Equal(t, time.Second, stallTimeout(option.MASQUEOutboundOptions{MASQUEConnectOptions: option.MASQUEConnectOptions{StallTimeout: badoption.Duration(time.Second)}}))
	require.Zero(t, stallTimeout(option.MASQUEOutboundOptions{MASQUEConnectOptions: option.MASQUEConnectOptions{StallTimeout: -1}}))

	opener, err := tunnelOpener(option.MASQUEOutboundOptions{MASQUEConnectOptions: option.MASQUEConnectOptions{Opener: "auto", OpenerWait: badoption.Duration(time.Second)}})
	require.NoError(t, err)
	require.Equal(t, masque.Opener{STUN: true, QUICv2: true, Wait: time.Second, Refresh: masque.DefaultOpenerRefresh}, opener)
}

// The scanner's HTTP/3 probe sends the tunnel's opener first; without one it sends none.
func TestH_MASQUEProbeSendsOpener(t *testing.T) {
	for _, withOpener := range []bool{true, false} {
		endpoint, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		noises := newMASQUENoises(N.SystemDialer, hMASQUETLS(t))
		if withOpener {
			noises.setOpener(masque.Opener{STUN: true, Refresh: -1})
		}
		scanner := &masqueScanner{noises: noises, probes: map[bool]warpscan.Probe{false: warpscan.MASQUEProbe(N.SystemDialer, noises.base, false)}}
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		go scanner.probe(false, "")(ctx, endpoint.LocalAddr().(*net.UDPAddr).AddrPort())
		buffer := make([]byte, 2048)
		require.NoError(t, endpoint.SetReadDeadline(time.Now().Add(2*time.Second)))
		n, _, err := endpoint.ReadFrom(buffer)
		require.NoError(t, err)
		cancel()
		endpoint.Close()
		isSTUN := n >= 20 && binary.BigEndian.Uint32(buffer[4:]) == 0x2112a442
		require.Equal(t, withOpener, isSTUN)
	}
}
