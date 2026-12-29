//go:build with_quic

package include

import (
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/hiddify/h2window"
	"github.com/sagernet/sing-box/hiddify/quicsend"
)

func init() {
	quic.HNewReceiveWindows = func(most int64) (quic.HReceiveWindows, int64) {
		streams, first := h2window.NewStreams(most)
		if streams == nil {
			return nil, 0
		}
		return quicWindows{streams}, first
	}
	quic.HNewSendMemory = func() quic.HSendMemory {
		if !h2window.Enabled {
			return nil
		}
		return quicSends{quicsend.New()}
	}
}

// quicSends has what a QUIC connection sends share the memory with all other protocols.
type quicSends struct{ *quicsend.Window }

func (s quicSends) Round(r quic.HSendRound) { s.Window.Round(r.Most, r.Limited, r.Carried, r.Took) }

// quicWindows has the streams of a QUIC connection share the memory with all other protocols.
type quicWindows struct{ streams *h2window.Streams }

func (w quicWindows) Received(id quic.StreamID, n int64) { w.streams.Received(uint32(id), n) }

func (w quicWindows) Read(id quic.StreamID, n int64, rtt time.Duration) int64 {
	return w.streams.Read(uint32(id), n, rtt)
}

func (w quicWindows) Debt() (int64, bool) { return w.streams.Debt() }

func (w quicWindows) Extra(n int64) bool { return w.streams.Extra(n) }

func (w quicWindows) Last(id quic.StreamID) { w.streams.Last(uint32(id)) }

func (w quicWindows) Done(id quic.StreamID) { w.streams.Done(uint32(id)) }

func (w quicWindows) Close() { w.streams.Close() }
