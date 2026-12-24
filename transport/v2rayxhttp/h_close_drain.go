package xhttp

import (
	"io"
	"sync/atomic"
	"time"
)

// What was written right before a close still goes out. In packet-up a write only fills the pipe of
// the upload loop, and a close ended the download at once; an Xray server drops the session with the
// uploads that wait in it as soon as its download ends. So the last bytes of a connection that sends
// and closes were lost. The download now ends when the uploads are answered, hCloseGrace after the
// close at the latest: whoever waits in a read is let go by that end. From Leadaxe/sing-box-lx SPEC 141.
const hCloseGrace = 200 * time.Millisecond

// hCloseLimit is the most the client of a closed connection is kept for its last uploads.
const hCloseLimit = 15 * time.Second

// hDrainReader is the download of a packet-up connection.
type hDrainReader struct {
	io.ReadCloser
	uploaded <-chan struct{} // closed when every upload has been answered or has failed; nil: not known
	closed   atomic.Bool
}

func hNewDrainReader(reader io.ReadCloser, client DialerClient, uploaded <-chan struct{}) io.ReadCloser {
	if client, ok := client.(*DefaultDialerClient); ok && client.httpVersion == "1.1" {
		uploaded = nil // PostPacket returns when the upload is sent, its answer is read with the next one
	}
	return &hDrainReader{ReadCloser: reader, uploaded: uploaded}
}

func (r *hDrainReader) Read(p []byte) (int, error) {
	if r.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	n, err := r.ReadCloser.Read(p)
	if err != nil && r.closed.Load() {
		err = io.ErrClosedPipe
	}
	return n, err
}

func (r *hDrainReader) Close() error {
	if r.closed.Swap(true) {
		return nil
	}
	go func() {
		hWaitFor(r.uploaded, hCloseGrace)
		_ = r.ReadCloser.Close()
	}()
	return nil
}

// hWaitFor waits until done is closed, for limit at most.
func hWaitFor(done <-chan struct{}, limit time.Duration) {
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}
