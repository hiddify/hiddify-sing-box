//go:build with_quic

package include

import (
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/hiddify/h2window"
)

func init() {
	quic.HNewReceiveWindows = func(most int64) (quic.HReceiveWindows, int64) {
		streams, first := h2window.NewStreams(most)
		if streams == nil {
			return nil, 0
		}
		return quicWindows{streams}, first
	}
}

// quicWindows has the streams of a QUIC connection share the memory with all other protocols.
type quicWindows struct{ streams *h2window.Streams }

func (w quicWindows) Received(id quic.StreamID, n int64) { w.streams.Received(uint32(id), n) }

func (w quicWindows) Read(id quic.StreamID, n int64, rtt time.Duration) int64 {
	return w.streams.Read(uint32(id), n, rtt)
}

func (w quicWindows) Debt() (int64, bool) { return w.streams.Debt() }

func (w quicWindows) Paused(longer time.Duration, enough int64) (ids []quic.StreamID) {
	for _, id := range w.streams.Paused(longer, enough) {
		ids = append(ids, quic.StreamID(id))
	}
	return
}

func (w quicWindows) Extra(n int64) bool { return w.streams.Extra(n) }

func (w quicWindows) Done(id quic.StreamID) { w.streams.Done(uint32(id)) }

func (w quicWindows) Close() { w.streams.Close() }
