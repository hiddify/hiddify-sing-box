package awg

import (
	"math"
	"strings"

	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
)

const (
	hMaxDatagram  = 65527   // the largest UDP payload
	hMaxJunkBytes = 8 << 20 // the junk before a handshake is built in memory
)

// checkSizes refuses sizes that crash the app or take its memory: they come from a subscription, and
// an s4 that leaves a message no room in its buffer ended the process at the first packet. A size that
// only keeps this server from answering is let through.
func checkSizes(awg option.AwgOptions) error {
	for _, field := range []struct {
		name       string
		value, max int
	}{
		{"jc", awg.Jc, math.MaxUint16},
		{"jmin", awg.Jmin, math.MaxUint16},
		{"jmax", awg.Jmax, math.MaxUint16},
		{"s1", awg.S1, hMaxDatagram - device.MessageInitiationSize},
		{"s2", awg.S2, hMaxDatagram - device.MessageResponseSize},
		{"s3", awg.S3, hMaxDatagram - device.MessageCookieReplySize},
		{"s4", awg.S4, device.MaxMessageSize - device.MessageTransportSize},
	} {
		if awg.Jc == 0 && field.value > 0 && strings.HasPrefix(field.name, "jm") {
			continue // no junk is sent
		}
		if field.value < 0 || field.value > field.max {
			return E.New("awg: ", field.name, " is ", field.value, ", must be from 0 to ", field.max)
		}
	}
	if awg.Jmin > awg.Jmax {
		return E.New("awg: jmin (", awg.Jmin, ") is over jmax (", awg.Jmax, ")")
	}
	if int64(awg.Jc)*int64(awg.Jmax) > hMaxJunkBytes {
		return E.New("awg: jc (", awg.Jc, ") times jmax (", awg.Jmax, ") is over ", hMaxJunkBytes, " bytes")
	}
	return nil
}
