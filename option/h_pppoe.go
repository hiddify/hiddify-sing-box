package option

import "github.com/sagernet/sing/common/json/badoption"

// PPPoEClientEndpointOptions are of a PPPoE session, which has no server address: the access
// concentrator is found on the interface.
type PPPoEClientEndpointOptions struct {
	Interface    string                     `json:"interface"`
	MACAddress   string                     `json:"mac_address,omitempty"`
	ServiceName  string                     `json:"service_name,omitempty"`
	ACName       string                     `json:"ac_name,omitempty"`
	Username     string                     `json:"username,omitempty"`
	Password     string                     `json:"password,omitempty"`
	AuthMethods  badoption.Listable[string] `json:"auth_methods,omitempty" enum:"mschapv2,eap-mschapv2,mschap,chap,pap,eap-md5"`
	MTU          uint32                     `json:"mtu,omitempty"`
	UDPMapping   UDPNATBehavior             `json:"udp_mapping,omitempty"`
	UDPFiltering UDPNATBehavior             `json:"udp_filtering,omitempty"`
	UDPNATMax    uint32                     `json:"udp_nat_max,omitempty"`
	UDPTimeout   badoption.Duration         `json:"udp_timeout,omitempty"`
	OnDemand     bool                       `json:"on_demand,omitempty"`
}
