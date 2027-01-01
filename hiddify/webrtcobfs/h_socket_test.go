package webrtcobfs

import (
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/hiddify/udpbuffer"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

func numbered(number uint32, size int) *buf.Buffer {
	packet := buf.NewSize(size)
	binary.BigEndian.PutUint32(packet.Extend(size), number)
	return packet
}

// The packets arrive in order, whether one goes out at a time or many.
func TestH_SocketKeepsTheOrder(t *testing.T) {
	from, to := listen(t), listen(t)
	udpbuffer.Grow(to)
	out, in := newSender(from), newReceiver(to)
	const count = 5000
	arrived := make(chan struct{})
	received := 0
	go func() {
		defer close(arrived)
		for next := uint32(0); next < count; received++ {
			packet, source, err := in.next()
			if err != nil || source != M.SocksaddrFromNet(from.LocalAddr()).Unwrap() {
				return
			}
			number := binary.BigEndian.Uint32(packet)
			if number < next {
				t.Error(number, " after ", next-1)
			}
			next = number + 1
			if len(packet) != 600+int(number%2)*80 {
				t.Error("size ", len(packet))
			}
		}
	}()
	for number := uint32(0); number < count; number += 2 {
		require.NoError(t, out.send([]*buf.Buffer{numbered(number, 600), numbered(number+1, 680)}, to.LocalAddr()))
		if number%50 == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	to.SetReadDeadline(time.Now().Add(time.Second)) // in case the last one is lost: the machine may be busy
	<-arrived
	require.Greater(t, received, count/2)
}

// stuckWriter does not write until it may.
type stuckWriter struct {
	release chan struct{}
	access  sync.Mutex
	batches []int
}

func (w *stuckWriter) WritePacketBatch(buffers []*buf.Buffer, _ []M.Socksaddr) error {
	<-w.release
	w.access.Lock()
	defer w.access.Unlock()
	w.batches = append(w.batches, len(buffers))
	buf.ReleaseMulti(buffers)
	return nil
}

// What comes while the socket is busy goes out together, a full queue makes the sender wait, and closing ends that.
func TestH_SocketQueue(t *testing.T) {
	writer := &stuckWriter{release: make(chan struct{}, 100)}
	out := newSender(listen(t))
	out.batch = writer
	to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	sent := make(chan error, 1000)
	go func() {
		for number := range uint32(2*queueMost + 10) {
			sent <- out.send([]*buf.Buffer{numbered(number, 10)}, to)
		}
		close(sent)
	}()
	require.Eventually(t, func() bool { return len(sent) >= queueMost }, time.Second, time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	require.Less(t, len(sent), 2*queueMost+10)
	writer.release <- struct{}{}
	writer.release <- struct{}{}
	require.Eventually(t, func() bool {
		writer.access.Lock()
		defer writer.access.Unlock()
		return len(writer.batches) >= 2 && writer.batches[1] > 50
	}, time.Second, time.Millisecond)
	for range 3 { // full again
		go out.send([]*buf.Buffer{numbered(1, 10)}, to)
	}
	out.close()
	close(writer.release)
	require.ErrorIs(t, out.send([]*buf.Buffer{numbered(1, 10)}, to), net.ErrClosed)
}
