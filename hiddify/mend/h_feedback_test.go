package mend

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

// hReported is a sender that has sent enough for any report to be about its packets.
func hReported(t *testing.T) *sending {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	conn, err := NewConn(socket, "secret", false, 0)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	s := newSending(conn, socket.LocalAddr())
	s.sealer.counter.Store(1 << 30)
	return s
}

func hReport(came, missed, lost, delivered uint32) []byte {
	body := make([]byte, feedbackSize)
	putUint40(body, 1)
	for i, n := range []uint32{came, missed, lost, delivered} {
		binary.BigEndian.PutUint32(body[5+4*i:], n)
	}
	return body
}

// When the other end restarts or forgets the session, its reports and its totals begin again, and are believed.
func TestH_AdaptsAfterTheOtherEndRestarted(t *testing.T) {
	s := hReported(t)
	for i := uint32(1); i <= 20; i++ {
		s.feedback(1, uint64(i)*50, hReport(i*1000, 0, 0, i*1000))
	}
	require.Less(t, s.loss, 0.001)
	low := s.rate
	for i := uint32(1); i <= 5; i++ { // now the line loses a tenth
		s.feedback(2, uint64(i), hReport(i*900, i*100, 0, i*1000))
	}
	require.InDelta(t, 0.1, s.loss, 0.01)
	require.Greater(t, s.rate, low)
	// an old report of the same session is still left out
	s.feedback(2, 3, hReport(5000, 5000, 0, 10000))
	require.InDelta(t, 0.1, s.loss, 0.01)
}

// A packet that was given up and still came is not a loss: the repairs do not grow for it.
func TestH_LatePacketsAreNotLost(t *testing.T) {
	s := hReported(t)
	s.feedback(1, 1, hReport(1000, 0, 0, 1000))
	margin := s.margin
	lost := uint32(0)
	for i := uint32(1); i <= 10; i++ {
		lost += 2
		s.feedback(1, uint64(2*i), hReport(1000+i*200, 0, lost, 1000+i*200-lost))
		margin = min(4, margin*1.3) // two of 200 were lost
		require.InDelta(t, margin, s.margin, 1e-9)
		lost -= 2 // both came
		s.feedback(1, uint64(2*i+1), hReport(1100+i*200, 0, lost, 1100+i*200))
		margin = max(0.5, margin*0.98)
		require.InDelta(t, margin, s.margin, 1e-9)
	}
}
