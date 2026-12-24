package socks

import (
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
)

// hOutboundNetworks leaves UDP out for SOCKS4 and SOCKS4a, which have no UDP command: an outbound
// that reported it was picked for UDP and every packet flow failed. SOCKS4a still carries UDP inside
// udp_over_tcp; SOCKS4 does not, because udp_over_tcp names its server by a domain and SOCKS4 passes
// IPv4 addresses only.
func hOutboundNetworks(version socks.Version, options option.SOCKSOutboundOptions) ([]string, error) {
	networks := options.Network.Build()
	if version == socks.Version5 || version == socks.Version4A && common.PtrValueOrDefault(options.UDPOverTCP).Enabled {
		return networks, nil
	}
	networks = common.Filter(networks, func(it string) bool { return it != N.NetworkUDP })
	if len(networks) == 0 {
		return nil, E.New("socks", version, " does not support UDP")
	}
	return networks, nil
}
