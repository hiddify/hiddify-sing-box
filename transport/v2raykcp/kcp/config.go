// Hiddify: Xray's mKCP config as a plain struct (Xray's is generated from protobuf), with the
// same fields and helpers. Under the Mozilla Public License 2.0, as Xray.

package kcp

// Config is the mKCP configuration, as Xray's kcp.Config.
type Config struct {
	Mtu              uint32
	Tti              uint32
	UplinkCapacity   uint32
	DownlinkCapacity uint32
	CwndMultiplier   uint32
	MaxSendingWindow uint32
	Client           bool // Hiddify: its connections are one user's, see h_send_budget.go
}

func (c *Config) GetSendingInFlightSize() uint32 {
	size := c.UplinkCapacity * 1024 * 1024 / c.Mtu / (1000 / c.Tti)
	if size < 8 {
		size = 8
	}
	return size
}

// GetSendingBufferSize is how many segments may wait for their acknowledgement.
//
// Hiddify: MaxSendingWindow counts the memory they take: a segment has a buffer of 1 KiB at least, and with the small
// MTU of xdns the window of 2 MiB held 16 MiB. With the usual MTU it is 2 KiB, so a full window takes 3 MiB.
func (c *Config) GetSendingBufferSize() uint32 {
	return c.MaxSendingWindow / max(c.Mtu, 1024)
}

// hUsefulSending is how many segments are of use in the sending window with this lowest round trip, in milliseconds:
// what is sent in two of them, as a lost segment stays until it was missed and came again. More only waits here instead
// of in the app; with less the window is what limits the speed. No less than two ticks, or smallSending.
func (c *Config) hUsefulSending(roundTrip uint32) uint32 {
	inFlight := uint64(c.GetSendingInFlightSize()) * uint64(max(c.CwndMultiplier, 1))
	useful := max(2*inFlight, 2*inFlight*uint64(roundTrip)/uint64(max(c.Tti, 1)))
	return uint32(min(max(useful, smallSending), uint64(c.GetSendingBufferSize())))
}

const smallSending = 256

func (c *Config) GetReceivingInFlightSize() uint32 {
	size := c.DownlinkCapacity * 1024 * 1024 / c.Mtu / (1000 / c.Tti)
	if size < 8 {
		size = 8
	}
	return size
}
