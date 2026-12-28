package kcp

// hSample is called with the lock held, for each measured round trip.
func (info *RoundTripInfo) hSample(rtt uint32) {
	if rtt != 0 && (info.lowest == 0 || rtt < info.lowest) {
		info.lowest = rtt
	}
}

// hLowest is the lowest round trip of the connection, 0 before the first: the line without what waits in front of it.
// mKCP has no congestion control. A window that follows the average grows with the queue it makes itself: on a line
// slower than uplink_capacity, up to max_sending_window, which is seconds of waiting for everybody on that line.
func (info *RoundTripInfo) hLowest() uint32 {
	info.RLock()
	defer info.RUnlock()
	return info.lowest
}
