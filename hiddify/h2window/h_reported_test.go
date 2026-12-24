package h2window

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// hGrantConn is a server: it hands out data and adds up what it is granted.
type hGrantConn struct {
	net.Conn
	in      bytes.Buffer
	allowed int64
}

func (c *hGrantConn) Read(p []byte) (int, error) { return c.in.Read(p) }

func (c *hGrantConn) Write(p []byte) (int, error) {
	for b := p; len(b) > 0; {
		length, kind, _, id := parseHeader(b)
		if kind == frameWindowUpdate && id == 1 {
			c.allowed += int64(binary.BigEndian.Uint32(b[headerLen:]))
		}
		b = b[headerLen+length:]
	}
	return len(p), nil
}

func hFrame(kind, flags byte, id uint32, payload []byte) []byte {
	frame := make([]byte, headerLen, headerLen+len(payload))
	frame[1], frame[2], frame[3], frame[4] = byte(len(payload)>>8), byte(len(payload)), kind, flags
	binary.BigEndian.PutUint32(frame[5:], id)
	return append(frame, payload...)
}

func hWindowUpdate(id uint32, n int64) []byte {
	return hFrame(frameWindowUpdate, 0, id, binary.BigEndian.AppendUint32(nil, uint32(n)))
}

// grpc-go fails a stream that gets more than its window, and raises the window only while two
// thirds of it arrive in a round trip. With three quarters as the most the server could have, one
// download in twenty stayed at a few Mbit/s.
func TestH_ReportedWindowFollowsTheClients(t *testing.T) {
	const window = 1 << 20
	server := &hGrantConn{}
	conn := NewReportedConn(server)
	conn.skip = 0 // the preface
	write := func(frame []byte) {
		_, err := conn.Write(frame)
		require.NoError(t, err)
	}
	write(hFrame(frameSettings, 0, 0, nil))
	write(hFrame(frameHeaders, flagEndHeaders, 1, nil))
	server.allowed = defaultWindow
	settings := binary.BigEndian.AppendUint32([]byte{0, settingInitialWindowSize}, window)
	write(hFrame(frameSettings, 0, 0, settings))
	server.allowed += startWindow - defaultWindow

	const message = 16 << 10
	var sent, told int64
	least := int64(window)
	p := make([]byte, headerLen+message)
	for i := range 2000 {
		require.GreaterOrEqual(t, server.allowed-sent, int64(message), "the server may not send")
		server.in.Write(hFrame(frameData, 0, 1, make([]byte, message)))
		sent += message
		for server.in.Len() > 0 {
			_, err := conn.Read(p)
			require.NoError(t, err)
		}
		conn.Consumed(1, message)
		if sent-told >= window/4 { // as grpc-go: what was read, a quarter of the window at a time
			write(hWindowUpdate(1, sent-told))
			told = sent
		}
		require.LessOrEqual(t, server.allowed, window+told, "more than grpc-go takes")
		if i > 1000 {
			least = min(least, server.allowed-sent)
		}
	}
	require.GreaterOrEqual(t, least, int64(window*7/10), "too little for grpc-go to raise its window")
	conn.end()
	requireBudgetFree(t)
}

// What was read counts as read before it is granted, which waits for an eighth of the window.
func TestH_ReportedIdleStreamGivesUpItsShare(t *testing.T) {
	conn := NewLazyConn(memoryConn{})
	defer conn.end()
	conn.clientWindow, conn.initial = 4<<20, startWindow
	conn.sent(frameHeaders, 1)
	s := conn.streams[1]
	s.useful, s.paceStart = 1<<30, time.Now() // the line carries any speed
	for range 1000 {
		conn.received(16<<10, frameData, 0, 1)
		conn.Consumed(1, 16<<10)
		s.roundStart = time.Now()
	}
	require.EqualValues(t, 4<<20, s.window)
	for s.unread.Load() > 0 { // up to the next grant
		conn.received(16<<10, frameData, 0, 1)
		conn.Consumed(1, 16<<10)
	}
	conn.received(400<<10, frameData, 0, 1)
	later := time.Now().Add(2 * idleAfter)
	require.False(t, s.isIdle(later)) // nobody has read it yet
	conn.Consumed(1, 400<<10)
	require.Greater(t, s.unread.Load(), int64(useStep)) // read, but not worth a grant
	require.True(t, s.isIdle(later))
}
