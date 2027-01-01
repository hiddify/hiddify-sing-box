package listener

import (
	"net/netip"
	"testing"
)

func TestH_PrivateSource(t *testing.T) {
	for address, private := range map[string]bool{
		"127.0.0.1": true, "::1": true, "192.168.1.5": true, "10.0.0.2": true, "172.16.3.4": true,
		"::ffff:192.168.1.5": true, "fd00::1": true, "fe80::1": true, "169.254.1.1": true,
		"8.8.8.8": false, "::ffff:8.8.8.8": false, "100.64.0.1": false, "2001:db8::1": false, "0.0.0.0": false,
	} {
		if got := hPrivateSource(netip.MustParseAddr(address)); got != private {
			t.Errorf("%s: %v", address, got)
		}
	}
}
