package xhttp

import (
	"io"
	"sync"

	"github.com/sagernet/sing-box/common/xray/buf"
)

// hUploadBody is the body of one upload. When a connection is lost, an HTTP client closes the body
// of its requests from another goroutine while one still reads it, which net/http allows. Closing
// gives the buffers back to their pool, so it waits for a read under way, and later reads fail.
type hUploadBody struct {
	access  sync.Mutex
	content buf.MultiBufferContainer
	closed  bool
}

func hNewUploadBody(content buf.MultiBuffer) io.ReadCloser {
	return &hUploadBody{content: buf.MultiBufferContainer{MultiBuffer: content}}
}

func (b *hUploadBody) Read(p []byte) (int, error) {
	b.access.Lock()
	defer b.access.Unlock()
	if b.closed {
		return 0, io.ErrClosedPipe
	}
	return b.content.Read(p)
}

func (b *hUploadBody) Close() error {
	b.access.Lock()
	defer b.access.Unlock()
	b.closed = true
	return b.content.Close()
}
