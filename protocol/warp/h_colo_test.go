package warp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/hiddify/edgescan"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestH_WARPColos(t *testing.T) {
	endpoint := func(scanner *option.WARPScannerOptions) *WARPEndpoint {
		return hNewWARP(t, hTestContext(t), option.WARPEndpointOptions{WARPConfig: hWARPConfig(t, hWARPConfigJSON), Scanner: scanner})
	}
	require.Nil(t, endpoint(&option.WARPScannerOptions{Enabled: true}).colos(), "every data center will do")
	require.Nil(t, endpoint(nil).colos())
	ep := endpoint(&option.WARPScannerOptions{Enabled: true, ExcludeColos: []option.WARPScanColo{"DME"}})
	require.NotNil(t, ep.colos())
	require.Same(t, ep.colos(), ep.colos(), "the answers are kept between starts")
	require.False(t, ep.colos().Rejects(netip.MustParseAddr("162.159.192.1")))
}

// Auto mode leaves MASQUE out of the race when its one range leads to an unwanted data center.
func TestH_WARPMasqueUnwanted(t *testing.T) {
	ep := hNewWARP(t, hTestContext(t), option.WARPEndpointOptions{WARPConfig: hWARPConfig(t, hWARPConfigJSON), Mode: modeAuto})
	require.False(t, ep.masqueUnwanted(context.Background()))
	// its data center cannot be told, and only one will do
	ep.coloKept = edgescan.NewColoFilter(hLogger(), hNoDialer{}, &option.WARPScannerOptions{Colos: []option.WARPScanColo{"FRA"}})
	require.Equal(t, masqueIncluded, ep.masqueUnwanted(context.Background()))
	// or it is only not to be another
	ep.coloKept = edgescan.NewColoFilter(hLogger(), hNoDialer{}, &option.WARPScannerOptions{ExcludeColos: []option.WARPScanColo{"DME"}})
	require.False(t, ep.masqueUnwanted(context.Background()))
}

type hNoDialer struct{ N.Dialer }

func (hNoDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, errors.New("no network")
}
