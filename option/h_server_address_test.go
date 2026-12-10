package option

import "testing"

func TestH_ServerAddress(t *testing.T) {
	vless := &VLESSOutboundOptions{ServerOptions: ServerOptions{Server: "example.com", ServerPort: 443}}
	cases := []struct {
		name    string
		options any
		want    string
	}{
		{"server options", vless, "example.com"},
		{"lazy", &HLazyOptions{Options: vless}, "example.com"},
		{"wireguard, one peer", &WireGuardEndpointOptions{Peers: []WireGuardPeer{{Address: "203.0.113.5"}}}, "203.0.113.5"},
		{"wireguard, two peers", &WireGuardEndpointOptions{Peers: []WireGuardPeer{{Address: "a"}, {Address: "b"}}}, ""},
		{"awg, one peer", &AwgEndpointOptions{Peers: []AwgPeerOptions{{Address: "203.0.113.6"}}}, "203.0.113.6"},
		{"group", &SelectorOutboundOptions{Outbounds: []string{"a"}}, ""},
		{"direct", &DirectOutboundOptions{}, ""},
	}
	for _, c := range cases {
		if got := ServerAddress(c.options); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
