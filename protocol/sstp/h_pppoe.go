package sstp

import (
	"context"
	"net"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-sstp"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

func registerPPPoE(registry *endpoint.Registry) {
	endpoint.Register[option.PPPoEClientEndpointOptions](registry, C.TypePPPoEClient, NewPPPoEClientEndpoint)
}

// NewPPPoEClientEndpoint is the SSTP client endpoint with PPPoE below its PPP: everything above the
// PPP (addresses, DNS, device, status) is the same.
func NewPPPoEClientEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.PPPoEClientEndpointOptions) (adapter.Endpoint, error) {
	identity := endpoint.NewAdapter(C.TypePPPoEClient, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, nil)
	c := &ClientEndpoint{
		server:   options.Interface,
		pppoe:    true,
		onDemand: options.OnDemand,
	}
	c.endpointBase = newEndpointBase(ctx, router, logger, identity, c, option.SSTPEndpointOptions{
		UDPMapping:   options.UDPMapping,
		UDPFiltering: options.UDPFiltering,
		UDPNATMax:    options.UDPNATMax,
	}, time.Duration(options.UDPTimeout))
	var (
		err        error
		macAddress net.HardwareAddr
	)
	if options.MACAddress != "" {
		macAddress, err = net.ParseMAC(options.MACAddress)
		if err != nil {
			return nil, E.Cause(err, "mac_address")
		}
	}
	c.client, err = sstp.NewClient(sstp.ClientOptions{
		Context:                ctx,
		Logger:                 logger,
		Username:               options.Username,
		Password:               options.Password,
		AuthMethods:            options.AuthMethods,
		MTU:                    options.MTU,
		IncomingPacketHeadroom: func() int { return c.device.FrontHeadroom() },
		OnTunnelConfiguration:  c.configureTunnel,
		OnTunnelClosed: func() {
			c.configuration.Store(tunnelConfiguration{})
		},
		PPPoE: &sstp.PPPoEOptions{
			Interface:   options.Interface,
			ServiceName: options.ServiceName,
			ACName:      options.ACName,
			MACAddress:  macAddress,
		},
	})
	if err != nil {
		return nil, err
	}
	c.deviceOptions.MTU = c.client.MTU()
	return c, nil
}

func (c *ClientEndpoint) protocolName() string {
	if c.pppoe {
		return C.VPNPPPoE
	}
	return C.VPNSSTP
}
