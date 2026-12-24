package xhttp

import (
	"time"

	"github.com/sagernet/sing-box/common/xray/buf"
	Xbadoption "github.com/sagernet/sing-box/common/xray/json/badoption"
	"github.com/sagernet/sing-box/common/xray/pipe"
	"github.com/sagernet/sing-box/hiddify/dynbuf"
)

// hPostSize is how large the posts of one packet-up connection may be.
//
// Xray collects up to 1 MB for each post, and holds two: the one going out and the one the app
// fills meanwhile. An app writes faster than any network sends, so both were always full: ten
// uploads held 17 MB, a third of what iOS gives a VPN, also where 64 KB would have been as fast. A
// post goes out every 30 ms at most, so its size limits the speed only on a network that takes it
// sooner; there it grows, up to what the server allows (sc_max_each_post_bytes).
type hPostSize struct {
	*dynbuf.Size
	piece int32
}

func hNewPostSize(most int32, interval Xbadoption.Range) hPostSize {
	worth := max(dynbuf.Worth, time.Duration(interval.To)*time.Millisecond)
	return hPostSize{dynbuf.Shared.NewSize(most, 2, worth), hUploadPiece(most)}
}

// pipeLimit is how much may wait for the next post while the writer still adds a piece.
func (s hPostSize) pipeLimit() int32 {
	return s.Limit() - s.piece
}

// next is the data of the next post. While there is none for a while, the connection rests.
func (s hPostSize) next(reader *pipe.Reader) (buf.MultiBuffer, error) {
	chunk, err := reader.ReadMultiBufferTimeout(dynbuf.RestAfter)
	if err == buf.ErrReadTimeout {
		s.Rest()
		return reader.ReadMultiBuffer()
	}
	return chunk, err
}

// sent tells that a post of size bytes was written in took.
func (s hPostSize) sent(size int32, took time.Duration) {
	s.Sent(size, size > s.pipeLimit(), took)
}
