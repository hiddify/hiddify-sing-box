package option

import E "github.com/sagernet/sing/common/exceptions"

// Rotation is after how many packets a WireGuard client goes on from a new local port, 0 for never: port_rotation, or
// wrotation, its name in GFW-knocker's Xray-core.
func (o WireGuardEndpointOptions) Rotation() (int, error) {
	packets := o.PortRotation
	if packets == 0 {
		packets = o.WRotation
	} else if o.WRotation != 0 && o.WRotation != packets {
		return 0, E.New("port_rotation and wrotation are two names of one setting, and differ")
	}
	switch {
	case packets == 0:
		return 0, nil
	case packets < 0:
		return 0, E.New("port_rotation is a number of packets, not ", packets)
	case o.ListenPort != 0:
		return 0, E.New("port_rotation is conflict with listen_port")
	case len(o.Peers) != 1 || o.Peers[0].Address == "":
		return 0, E.New("port_rotation needs exactly one peer, with an address")
	}
	return packets, nil
}
