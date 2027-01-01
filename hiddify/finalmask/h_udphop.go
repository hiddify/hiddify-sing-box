package finalmask

import (
	"context"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"

	"github.com/sagernet/sing-box/hiddify/porthop"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/udphop"
)

// UDPHopMask is Xray's udphop, and its mode packetLocal of GFW-knocker's Xray-core: a new local port after a few packets
// (see hiddify/porthop, and hiddify-core#319).
type UDPHopMask struct {
	UDPHop
	Packets         Int32Range `json:"packets"`
	PacketsReceived Int32Range `json:"packetsReceived"`
	ResendAfter     Int32Range `json:"resendAfter"` // milliseconds
}

func (c *UDPHopMask) BuildUdpmask() (internet.UDPMask, error) {
	var packetLocal bool
	var modes []string
	for _, mode := range strings.Split(c.Mode, ",") {
		if strings.EqualFold(mode, "packetLocal") {
			packetLocal = true
		} else {
			modes = append(modes, mode)
		}
	}
	if !packetLocal {
		for name, value := range map[string]Int32Range{"packets": c.Packets, "packetsReceived": c.PacketsReceived, "resendAfter": c.ResendAfter} {
			if value != (Int32Range{}) {
				return nil, E.New(name, " is only for the mode packetLocal")
			}
		}
		return buildXrayUDPHop(c.UDPHop)
	}
	settings := c.UDPHop
	settings.Mode = strings.Join(modes, ",")
	if len(modes) == 0 {
		settings.Mode = "perConnRemote" // one is required, and its addresses are left out below
	}
	config, err := buildXrayUDPHop(settings)
	if err != nil {
		return nil, err
	}
	if len(modes) == 0 {
		config.RemoteIPs, config.RemotePorts = nil, nil
	}
	if config.Local {
		return nil, E.New("the modes packetLocal and intervalLocal can not be combined")
	}
	mask := &packetLocalMask{ports: config.RemotePorts}
	for _, prefix := range config.RemoteIPs {
		mask.addresses = append(mask.addresses, netip.MustParsePrefix(prefix)) // Build made them
	}
	if config.Remote {
		mask.options.Interval = porthop.Range{From: int(config.IntervalMin), To: int(config.IntervalMax)}
	}
	// GFW-knocker measured a filter that cuts a flow after 12 to 17 packets: 4 to 8 on a port worked, and 12 did not
	mask.options.Packets = porthop.Range{From: 6, To: 10}
	for _, setting := range []struct {
		name  string
		value Int32Range
		least int32
		to    *porthop.Range
	}{
		{"packets", c.Packets, 1, &mask.options.Packets},
		{"packetsReceived", c.PacketsReceived, 1, &mask.options.Received},
		{"resendAfter", c.ResendAfter, 100, &mask.options.Resend},
	} {
		if setting.value == (Int32Range{}) {
			continue
		}
		if setting.value.From < setting.least {
			return nil, E.New(setting.name, " must be at least ", setting.least, ", not ", setting.value.String())
		}
		*setting.to = porthop.Range{From: int(setting.value.From), To: int(setting.value.To)}
	}
	return mask, nil
}

func buildXrayUDPHop(settings UDPHop) (*udphop.Config, error) {
	config, err := settings.Build()
	if err != nil {
		return nil, err
	}
	return config.(*udphop.Config), nil
}

type packetLocalMask struct {
	options   porthop.Options
	addresses []netip.Prefix // of the server, when it has more than the one of the connection
	ports     []uint32
}

// HandleDial tells Xray that the mask opens its sockets itself.
func (*packetLocalMask) HandleDial() {}

func (m *packetLocalMask) WrapPacketConnClient(ctx context.Context, _ net.PacketConn, destination *xnet.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	m.pick(destination)
	target := *destination
	return porthop.New(ctx, m.options, func(ctx context.Context, newAddress bool) (net.PacketConn, net.Addr, error) {
		if newAddress {
			m.pick(&target)
		}
		return dialer.DialUDP(ctx, target)
	}, func(err error) {
		errors.LogErrorInner(context.Background(), err, "udphop: no new local port")
	})
}

func (m *packetLocalMask) WrapPacketConnServer(context.Context, net.PacketConn) (net.PacketConn, error) {
	return nil, E.New("udphop is for clients only")
}

// pick puts one of the server's addresses and ports into destination.
func (m *packetLocalMask) pick(destination *xnet.Destination) {
	if len(m.addresses) > 0 {
		destination.Address = xnet.IPAddress(randomAddress(m.addresses[rand.IntN(len(m.addresses))]).AsSlice())
	}
	if len(m.ports) > 0 {
		destination.Port = xnet.Port(m.ports[rand.IntN(len(m.ports))])
	}
}

func randomAddress(prefix netip.Prefix) netip.Addr {
	address := prefix.Addr().AsSlice()
	for bit := prefix.Bits(); bit < len(address)*8; bit++ {
		mask := byte(0x80) >> (bit % 8)
		address[bit/8] &^= mask
		if rand.IntN(2) == 1 {
			address[bit/8] |= mask
		}
	}
	random, _ := netip.AddrFromSlice(address)
	return random
}
