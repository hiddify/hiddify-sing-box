package kcp

import "testing"

// The window counts the memory of the segments, not what is in them, and is no larger than of use: what two round trips
// send. With less the window is the limit: at 160 ms the default sent 25 of the 40 Mbit/s of its uplink capacity.
func TestH_SendingWindow(t *testing.T) {
	const inFlight = 5 << 20 / 1350 / 20
	for name, test := range map[string]struct {
		config    Config
		roundTrip uint32
		want      uint32
	}{
		"xdns":      {Config{Mtu: 130, Tti: 50, UplinkCapacity: 50, CwndMultiplier: 1, MaxSendingWindow: 2 << 20}, 0, 2 << 10},
		"not known": {Config{Mtu: 1350, Tti: 50, UplinkCapacity: 5, CwndMultiplier: 1, MaxSendingWindow: 2 << 20}, 0, 2 * inFlight},
		"near":      {Config{Mtu: 1350, Tti: 50, UplinkCapacity: 5, CwndMultiplier: 1, MaxSendingWindow: 2 << 20}, 50, 2 * inFlight},
		"60 ms":     {Config{Mtu: 1350, Tti: 50, UplinkCapacity: 5, CwndMultiplier: 1, MaxSendingWindow: 2 << 20}, 160, 2 * inFlight * 160 / 50},
		"far":       {Config{Mtu: 1350, Tti: 50, UplinkCapacity: 5, CwndMultiplier: 1, MaxSendingWindow: 2 << 20}, 400, 2 << 20 / 1350},
		"fast":      {Config{Mtu: 1350, Tti: 50, UplinkCapacity: 50, CwndMultiplier: 1, MaxSendingWindow: 2 << 20}, 0, 2 << 20 / 1350},
		"slow":      {Config{Mtu: 1350, Tti: 50, UplinkCapacity: 1, CwndMultiplier: 1, MaxSendingWindow: 2 << 20}, 0, smallSending},
		"small":     {Config{Mtu: 1350, Tti: 50, UplinkCapacity: 5, CwndMultiplier: 1, MaxSendingWindow: 64 << 10}, 400, 64 << 10 / 1350},
		"multiple":  {Config{Mtu: 1350, Tti: 50, UplinkCapacity: 5, CwndMultiplier: 20, MaxSendingWindow: 2 << 20}, 0, 2 << 20 / 1350},
	} {
		if size := test.config.hUsefulSending(test.roundTrip); size != test.want {
			t.Errorf("%s: %d segments, want %d", name, size, test.want)
		}
	}
}
