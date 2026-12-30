package mendlink

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A dial that is cancelled just as its connection opens closes that connection: nobody else has it.
func TestH_CancelledDialClosesWhatComesLate(t *testing.T) {
	dialing, open := make(chan struct{}), make(chan struct{})
	ours, theirs := net.Pipe()
	defer theirs.Close()
	client := NewClient(t.Context(), "secret")
	client.Packets = func(context.Context) (net.PacketConn, net.Addr, error) { return nil, nil, net.ErrClosed }
	client.TCP = func(context.Context) (net.Conn, error) {
		close(dialing)
		<-open
		return ours, nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		<-dialing
		cancel()
	}()
	_, err := client.DialTCP(ctx)
	require.ErrorIs(t, err, context.Canceled)
	close(open)
	require.NoError(t, theirs.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err = theirs.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF, "it was left open")
}
