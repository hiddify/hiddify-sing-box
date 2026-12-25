package wireguard

import (
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/hiddify/mtusearch"
)

// A packet larger than the lowered MTU is answered with "packet too big" instead of being sent.
func TestH_MTUProbeAnswerTooBig(t *testing.T) {
	router := newPeerRouter(DeviceOptions{MTU: 1280, Address: []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")}})
	defer router.close()
	router.memoryTun.UpdateMTU(1200)
	large := mtusearch.EchoRequest(netip.MustParseAddr("172.16.0.2"), netip.MustParseAddr("1.1.1.1"), 1, 1, 1280)
	if !router.answerTooBig(large) {
		t.Errorf("a 1280-byte packet passed an MTU of 1200")
	}
	small := mtusearch.EchoRequest(netip.MustParseAddr("172.16.0.2"), netip.MustParseAddr("1.1.1.1"), 1, 1, 1200)
	if router.answerTooBig(small) {
		t.Errorf("a 1200-byte packet was held back")
	}
}
