package psiphon

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	psiphon "github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon"
	"github.com/sagernet/sing-box/hiddify/edgescan"
	"github.com/sagernet/sing-box/log"

	"github.com/stretchr/testify/require"
)

func hScanOutbound(t *testing.T) (*Outbound, *edgeScanner) {
	s := hLastWayScanner(t)
	h := &Outbound{logger: log.NewNOPFactory().Logger(), scanner: s, psiphon: &Psiphon{config: &psiphon.Config{}}}
	h.psiphon.config.LimitTunnelProtocols = firstHopProtocols
	return h, s
}

// hFirstShare is how often protocol is among the protocols tried first, over draws scans.
func hFirstShare(h *Outbound, network edgescan.NetworkInfo, results []edgescan.Result, protocol string) float64 {
	const draws = 1000
	found := 0
	for range draws {
		h.useScan(network, results, nil)
		if slices.Contains(h.psiphon.config.InitialLimitTunnelProtocols, protocol) {
			found++
		}
	}
	return float64(found) / draws
}

var (
	hFastly = edgescan.Result{Target: edgescan.Target{AddrPort: netip.MustParseAddrPort("151.101.1.1:443")}}
	hNoCDN  = edgescan.Result{Target: edgescan.Target{AddrPort: netip.MustParseAddrPort("192.0.2.1:443")}}
)

// #2703: on a network that drops the direct dials, the scan found CDN routes, but the core spent
// its candidates on the other protocols and never dialed over them (none were first on a network
// with no rated protocol). The protocols tried first are drawn from all of them by weight; the
// routes weigh the protocol that dials over them up.
func TestH_PsiphonScanRoutesFirst(t *testing.T) {
	h, _ := hScanOutbound(t)
	config := h.psiphon.config
	network := edgescan.NetworkInfo{Name: "wifi/CN"}

	h.useScan(network, []edgescan.Result{hFastly}, nil)
	require.Equal(t, "wifi/CN", config.NetworkID)
	require.Len(t, config.FrontedMeekDialOverrides, 1)
	require.False(t, config.FrontedMeekCDNScanUseBuiltInSpec)
	require.Len(t, config.InitialLimitTunnelProtocols, preferredProtocols, "the others share the first candidates: no stall when no server matches the routes")
	require.Equal(t, preferredCandidates, config.InitialLimitTunnelProtocolsCandidateCount)

	withRoutes := hFirstShare(h, network, []edgescan.Result{hFastly}, "FRONTED-MEEK-CDN-OSSH")
	without := hFirstShare(h, network, []edgescan.Result{hNoCDN}, "FRONTED-MEEK-CDN-OSSH")
	require.Greater(t, withRoutes, 0.45, "weight 4 against 1: about 0.58")
	require.Less(t, without, 0.32, "an even draw: 3 of 14, about 0.21")
	require.Greater(t, without, 0.1, "every protocol has its turn")

	h.useScan(network, []edgescan.Result{hNoCDN}, nil)
	require.Empty(t, config.FrontedMeekDialOverrides)
	require.True(t, config.FrontedMeekCDNScanUseBuiltInSpec)
	h.useScan(network, nil, errors.New("nothing answered"))
	require.Empty(t, config.FrontedMeekDialOverrides)
	require.Len(t, config.InitialLimitTunnelProtocols, preferredProtocols)

	// a deep search: the core's aggressive mode would dial the first protocols alone, for the
	// whole attempt, so none are first
	config.AggressiveEstablishment = true
	h.useScan(network, []edgescan.Result{hFastly}, nil)
	require.Len(t, config.FrontedMeekDialOverrides, 1)
	require.Empty(t, config.InitialLimitTunnelProtocols)
	require.Zero(t, config.InitialLimitTunnelProtocolsCandidateCount)
}

// The draw follows how often each protocol got through on the network: a tunnel that comes up
// gives its protocol a point, an attempt that ends without one takes a point from its first ones.
func TestH_PsiphonFirstBySuccess(t *testing.T) {
	h, s := hScanOutbound(t)
	network := edgescan.NetworkInfo{Name: "wifi/IR"}
	even := hFirstShare(h, network, []edgescan.Result{hNoCDN}, "OSSH")
	for range 3 {
		s.book.MethodSuccess("wifi/IR", protocolMethod("OSSH"), time.Now())
	}
	require.Greater(t, hFirstShare(h, network, []edgescan.Result{hNoCDN}, "OSSH"), even+0.1, "3 points: about 0.42 against 0.21")

	s.attemptFirst("wifi/IR", []string{"SSH", "TLS-OSSH"})
	s.firstFailed()
	score, rated := s.book.MethodScore("wifi/IR", protocolMethod("SSH"))
	require.True(t, rated)
	require.Negative(t, int(score))
	failed, _ := s.book.MethodScore("wifi/IR", protocolMethod("TLS-OSSH"))
	require.Negative(t, int(failed))
	score, _ = s.book.MethodScore("wifi/IR", protocolMethod("OSSH"))
	require.Positive(t, int(score), "not tried first: left alone")

	s.firstFailed() // once per attempt
	again, _ := s.book.MethodScore("wifi/IR", protocolMethod("TLS-OSSH"))
	require.Equal(t, failed, again)
}

// Behind its upstream proxy (the outbound's SOCKS bridge) the core leaves the QUIC protocols out:
// drawn first, they took the place of protocols it can dial, and an attempt whose other first
// protocols no server had dialed nothing.
func TestH_PsiphonFirstDialable(t *testing.T) {
	h, _ := hScanOutbound(t)
	config := h.psiphon.config
	network := edgescan.NetworkInfo{Name: "wifi/CN"}
	config.UpstreamProxyURL = "socks5://127.0.0.1:1080"
	for range 200 {
		h.useScan(network, []edgescan.Result{hFastly}, nil)
		require.Len(t, config.InitialLimitTunnelProtocols, preferredProtocols)
		for _, first := range config.InitialLimitTunnelProtocols {
			require.NotContains(t, first, "QUIC")
		}
	}
	require.Equal(t, chainedProtocols, dialableProtocols(config), "the TCP ones")
	config.UpstreamProxyURL = ""
	require.Len(t, dialableProtocols(config), len(firstHopProtocols))
}

// An attempt that was stopped (another network, a deep search asked for, the outbound closing)
// takes no point from its first protocols; one the core gave up on does.
func TestH_PsiphonAttemptFailed(t *testing.T) {
	require.False(t, attemptFailed(nil))
	require.False(t, attemptFailed(context.Canceled))
	require.True(t, attemptFailed(errors.New("the controller stopped before it connected")))
}

func TestH_PsiphonCDNRouteProtocols(t *testing.T) {
	require.Equal(t, []string{"FRONTED-MEEK-CDN-OSSH"}, cdnRouteProtocols(firstHopProtocols))
	require.Empty(t, cdnRouteProtocols(chainedProtocols[:5]))
}
