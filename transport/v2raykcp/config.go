//go:build with_kcp

package v2raykcp

import (
	"github.com/sagernet/sing-box/hiddify/h2window"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/sagernet/sing-box/transport/v2raykcp/kcp"
)

// newConfig builds Xray's mKCP config with Xray's defaults and checks.
func newConfig(options option.V2RayKCPOptions) (*kcp.Config, error) {
	config := &kcp.Config{
		Mtu:              1350,
		Tti:              50,
		UplinkCapacity:   5,
		DownlinkCapacity: 20,
		CwndMultiplier:   1,
		MaxSendingWindow: 2 * 1024 * 1024,
	}
	small := common.LowMemory || h2window.Enabled
	if small {
		// Each connection may fill its window: with 2 MB, eight uploads took 16 of the 50 MB of iOS's VPN, and
		// the core ended every connection to survive. This is still 70 Mbit/s for each at 60 ms.
		config.MaxSendingWindow = 512 * 1024
	}
	if options.MTU != 0 {
		config.Mtu = options.MTU
	}
	if options.TTI != 0 {
		config.Tti = options.TTI
	}
	if options.UplinkCapacity != 0 {
		config.UplinkCapacity = options.UplinkCapacity
	}
	if options.DownlinkCapacity != 0 {
		config.DownlinkCapacity = options.DownlinkCapacity
	}
	if small {
		// That much, for 50 ms, may wait here to be read: 5 MB for each connection with a capacity of 100.
		config.DownlinkCapacity = min(config.DownlinkCapacity, 20)
	}
	if options.CwndMultiplier != 0 {
		config.CwndMultiplier = options.CwndMultiplier
	}
	if options.MaxSendingWindow != 0 {
		config.MaxSendingWindow = options.MaxSendingWindow
	}
	if config.Mtu < 21 {
		return nil, E.New("mKCP mtu must be at least 21")
	}
	if config.Mtu > kcp.MaxMtu {
		return nil, E.New("mKCP mtu must be at most ", kcp.MaxMtu)
	}
	if config.Tti < 10 || config.Tti > 1000 {
		return nil, E.New("mKCP tti must be between 10 and 1000")
	}
	if config.GetSendingBufferSize() == 0 {
		return nil, E.New("mKCP max_sending_window must be at least the mtu")
	}
	return config, nil
}
