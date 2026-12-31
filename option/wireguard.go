package option

import (
	"context"
	"net/netip"

	C "github.com/sagernet/sing-box/constant"
	hiddify "github.com/sagernet/sing-wireguard/hiddify"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
)

type WireGuardEndpointOptions struct {
	System       bool                             `json:"system,omitempty"`
	Name         string                           `json:"name,omitempty"`
	MTU          uint32                           `json:"mtu,omitempty"`
	Address      badoption.Listable[netip.Prefix] `json:"address"`
	PrivateKey   string                           `json:"private_key"`
	ListenPort   uint16                           `json:"listen_port,omitempty"`
	Peers        []WireGuardPeer                  `json:"peers,omitempty"`
	UDPTimeout   badoption.Duration               `json:"udp_timeout,omitempty"`
	UDPMapping   UDPNATBehavior                   `json:"udp_mapping,omitempty"`
	UDPFiltering UDPNATBehavior                   `json:"udp_filtering,omitempty"`
	UDPNATMax    uint32                           `json:"udp_nat_max,omitempty"`
	Workers      int                              `json:"workers,omitempty"`
	OnDemand     bool                             `json:"on_demand,omitempty"`
	DialerOptions

	Noise hiddify.NoiseOptions `json:"noise,omitempty"` //H
	AWG   *AwgOptions          `json:"awg,omitempty"`   //H
	// MTUDiscovery lowers the MTU to what gets through the tunnel; on unless false. //H
	MTUDiscovery *bool `json:"mtu_discovery,omitempty"` //H
	// FallbackAddress are tried in turn, on the peer's port, when the only peer's address gets no //H
	// handshake. //H
	FallbackAddress badoption.Listable[netip.Addr] `json:"fallback_address,omitempty"` //H
	// PortRotation is after how many packets the tunnel makes a new handshake from a new local port; //H
	// off when 0. WRotation is its other name, see Rotation. //H
	PortRotation int `json:"port_rotation,omitempty"` //H
	WRotation    int `json:"wrotation,omitempty"`     //H
}

type WireGuardPeer struct {
	// H: connections from this peer are accounted to this user (metadata.User)
	Username                    string                       `json:"name,omitempty"`
	Tag                         string                       `json:"tag,omitempty"`
	Address                     string                       `json:"address,omitempty"`
	Port                        uint16                       `json:"port,omitempty"`
	PublicKey                   string                       `json:"public_key,omitempty"`
	PreSharedKey                string                       `json:"pre_shared_key,omitempty"`
	AllowedIPs                  LegacyListable[netip.Prefix] `json:"allowed_ips,omitempty"`
	PersistentKeepaliveInterval uint16                       `json:"persistent_keepalive_interval,omitempty"`
	Reserved                    []uint8                      `json:"reserved,omitempty"`
}

type WARPEndpointOptions struct { //H
	System     bool               `json:"system,omitempty"`
	Name       string             `json:"name,omitempty"`
	ListenPort uint16             `json:"listen_port,omitempty"`
	UDPTimeout badoption.Duration `json:"udp_timeout,omitempty"`
	Workers    int                `json:"workers,omitempty"`
	Profile    WARPProfile        `json:"profile,omitempty"`
	DialerOptions

	UniqueIdentifier string `json:"unique_identifier,omitempty"`
	ServerOptions
	Noise hiddify.NoiseOptions `json:"noise,omitempty"`
	AWG   *AwgOptions          `json:"awg,omitempty"`
	// Mode is the tunnel: "wg", "awg", "masque", or "auto" (the fastest that answers). Empty
	// follows the masque and awg blocks.
	Mode string `json:"mode,omitempty"`
	// MASQUE makes WARP use MASQUE (HTTP/3 or HTTP/2) instead of WireGuard; not with awg.
	MASQUE *WARPMASQUEOptions `json:"masque,omitempty"`
	*C.WARPConfig
	MTU     uint32              `json:"mtu,omitempty"`
	Scanner *WARPScannerOptions `json:"scanner,omitempty"`
	// RotatePorts tries the profile's next port when the one in use gets no handshake (without the
	// scanner and server_port); on unless false.
	RotatePorts *bool `json:"rotate_ports,omitempty"`
	// MTUDiscovery is the tunnel's mtu_discovery (WireGuard or AmneziaWG); on unless false.
	MTUDiscovery *bool `json:"mtu_discovery,omitempty"`
	// FallbackAddress is the tunnel's fallback_address (WireGuard or AmneziaWG): other WARP
	// addresses, tried on the same port when the one in use gets no handshake.
	FallbackAddress badoption.Listable[netip.Addr] `json:"fallback_address,omitempty"`
	// PeerOutsideRanges is where a profile peer address outside Cloudflare's WARP ranges (an
	// API-assigned 172.66.x that answers no handshake) goes: "last" (default), after a WARP
	// address, or "first" (also "keep"), dialled first as before.
	PeerOutsideRanges string `json:"peer_outside_ranges,omitempty"`
	// NAT64 dials the WireGuard or AmneziaWG peer through a public NAT64 when the endpoint has a
	// detour; off unless set.
	NAT64 *WARPNAT64Options `json:"nat64,omitempty"`
	// PersistentKeepaliveInterval is the keepalive of the WireGuard or AmneziaWG peer, in seconds;
	// 0 is 25, at most 50 (the ready check needs a fresh handshake).
	PersistentKeepaliveInterval uint16 `json:"persistent_keepalive_interval,omitempty"`
}

type WARPProfile struct { //H
	ID         string `json:"id,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	AuthToken  string `json:"auth_token,omitempty"`
	Recreate   bool   `json:"recreate,omitempty"`
	Detour     string `json:"detour,omitempty"`
	License    string `json:"license,omitempty"`
	// CheckOnReject asks the API about a pooled MASQUE device at once when the edge refuses it,
	// rather than after minutes of not being connected; on unless false.
	CheckOnReject *bool `json:"check_on_reject,omitempty"`
	// RejectCheckInterval is the least time between two such checks; 1m by default.
	RejectCheckInterval badoption.Duration `json:"reject_check_interval,omitempty"`
}

type LegacyWireGuardOutboundOptions struct { //H
	DialerOptions
	SystemInterface bool                             `json:"system_interface,omitempty"`
	GSO             bool                             `json:"gso,omitempty"`
	InterfaceName   string                           `json:"interface_name,omitempty"`
	LocalAddress    badoption.Listable[netip.Prefix] `json:"local_address"`
	PrivateKey      string                           `json:"private_key"`
	Peers           []LegacyWireGuardPeer            `json:"peers,omitempty"`
	ServerOptions
	PeerPublicKey string      `json:"peer_public_key"`
	PreSharedKey  string      `json:"pre_shared_key,omitempty"`
	Reserved      []uint8     `json:"reserved,omitempty"`
	Workers       int         `json:"workers,omitempty"`
	MTU           uint32      `json:"mtu,omitempty"`
	Network       NetworkList `json:"network,omitempty"`
}

type LegacyWireGuardPeer struct { //H
	ServerOptions
	PublicKey    string                           `json:"public_key,omitempty"`
	PreSharedKey string                           `json:"pre_shared_key,omitempty"`
	AllowedIPs   badoption.Listable[netip.Prefix] `json:"allowed_ips,omitempty"`
	Reserved     []uint8                          `json:"reserved,omitempty"`
}

// badjson removes empty arrays, but an explicit allowed_ips must never enable peer selection.
func (o *WireGuardEndpointOptions) checkPeerFields(ctx context.Context, content []byte) error {
	var fields struct {
		Peers []struct {
			Tag        json.RawMessage `json:"tag"`
			AllowedIPs json.RawMessage `json:"allowed_ips"`
		} `json:"peers"`
	}
	err := json.UnmarshalContext(ctx, content, &fields)
	if err != nil {
		return err
	}
	if len(fields.Peers) != len(o.Peers) {
		return E.New("invalid WireGuard peer list")
	}
	for i, peer := range fields.Peers {
		if len(peer.AllowedIPs) > 0 && len(o.Peers[i].AllowedIPs) == 0 {
			return E.New("missing allowed ips for peer ", i)
		}
		if len(peer.Tag) > 0 && o.Peers[i].Tag == "" {
			return E.New("empty tag for peer ", i)
		}
	}
	return nil
}
