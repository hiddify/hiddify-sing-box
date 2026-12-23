package xhttp

import (
	"bytes"
	"fmt"
	"io"
	"testing"

	"github.com/sagernet/sing-box/common/xray/buf"

	"github.com/stretchr/testify/require"
)

// The HTTP/2 client closes the body of an upload when its connection is lost, while another
// goroutine still reads it. The read then used buffers already given back, and panicked: in a
// goroutine of the HTTP client, which ends the whole app (hiddify-app #3053).
func TestH_UploadBodyClosedWhileRead(t *testing.T) {
	payload := bytes.Repeat([]byte("hiddify!"), 8*buf.Size/8)
	for i := range 20000 {
		body := hNewUploadBody(buf.MergeBytes(nil, payload))
		started := make(chan struct{})
		read := make(chan error, 1)
		go func() {
			defer func() {
				if r := recover(); r != nil {
					read <- fmt.Errorf("panic: %v", r)
				}
			}()
			close(started)
			p := make([]byte, 1024)
			for {
				n, err := body.Read(p)
				if !bytes.Equal(p[:n], payload[:n]) {
					read <- fmt.Errorf("read other data")
					return
				}
				if err != nil {
					read <- nil
					return
				}
			}
		}()
		<-started
		require.NoError(t, body.Close())
		require.NoError(t, <-read, "round %d", i)
	}
}

func TestH_UploadBody(t *testing.T) {
	payload := bytes.Repeat([]byte("hiddify!"), 3*buf.Size/8)
	body := hNewUploadBody(buf.MergeBytes(nil, payload))
	content, err := io.ReadAll(body)
	require.NoError(t, err)
	require.Equal(t, payload, content)
	require.NoError(t, body.Close())
	require.NoError(t, body.Close(), "closed twice")
	_, err = body.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.ErrClosedPipe)
}
