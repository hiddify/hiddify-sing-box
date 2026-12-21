//go:build with_gvisor

package masque

// hDrainOutbound releases the packets the stack queued for the device that no Read took: each
// holds a reference taken when it was queued, and after Close nothing reads the queue. A packet on
// its way into the queue holds queueing to read; done is closed first, so such a packet stops
// waiting for room, and once queueing is taken here no packet can be queued any more (WritePackets
// checks done first). Read may still take a packet meanwhile; it releases what it takes.
func (w *stackDevice) hDrainOutbound() {
	w.queueing.Lock()
	w.queueing.Unlock() //nolint:staticcheck // only waits for the packets on their way in
	for {
		select {
		case packet := <-w.outbound:
			packet.DecRef()
		default:
			return
		}
	}
}
