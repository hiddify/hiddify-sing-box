package tunnel

import (
	"context"
	"io"
	"sync"
	"testing"

	"github.com/sagernet/sing-box/log"

	"github.com/stretchr/testify/require"
)

// A UDP reply that comes while its connection closes went into a closed channel: a panic, which
// ended the whole app.
func TestH_UDPReplyDuringClose(t *testing.T) {
	tunnel := &hTunnel{}
	bridge := NewJoinerBridge(tunnel, log.NewNOPFactory().Logger())
	bridge.MarkReady()
	payload := make([]byte, 60000) // its copy leaves time for the close
	for range 20000 {
		conn, err := bridge.ListenPacket(context.Background(), "1.1.1.1:53")
		require.NoError(t, err)
		id := conn.(*tunnelPacketConn).id
		var group sync.WaitGroup
		group.Add(2)
		go func() {
			defer group.Done()
			for range 8 {
				bridge.handleJoinerMessage(id, MsgUDPReply, payload)
			}
		}()
		go func() {
			defer group.Done()
			conn.Close()
		}()
		group.Wait()
		buffer := make([]byte, 16)
		for {
			_, err = conn.Read(buffer)
			if err != nil {
				break
			}
		}
		require.ErrorIs(t, err, io.EOF)
	}
}
