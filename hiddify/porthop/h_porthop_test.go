package porthop

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// memPort is a local port without a socket, for the fake clock.
type memPort struct {
	net.PacketConn
	in     chan byte
	closed chan struct{}
	sent   []memSent
}

type memSent struct {
	b  byte
	at time.Duration
}

var errPort = errors.New("port failed")

func (p *memPort) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case v, open := <-p.in:
		if !open {
			return 0, nil, errPort
		}
		b[0] = v
		return 1, &net.UDPAddr{}, nil
	case <-p.closed:
		return 0, nil, net.ErrClosed
	}
}
func (p *memPort) Close() error { close(p.closed); return nil } // panics the second time

type memHop struct {
	*Conn
	t     *testing.T
	start time.Time
	ports []*memPort
	moved []bool // newAddress of each
	fail  error
	told  []error
}

func (h *memHop) write(p *memPort, b byte) { p.sent = append(p.sent, memSent{b, time.Since(h.start)}) }

type writingPort struct {
	*memPort
	h *memHop
}

func (p writingPort) WriteTo(b []byte, _ net.Addr) (int, error) {
	p.h.write(p.memPort, b[0])
	return len(b), nil
}

func hop(t *testing.T, options Options) *memHop {
	h := &memHop{t: t, start: time.Now()}
	conn, err := New(t.Context(), options, func(_ context.Context, newAddress bool) (net.PacketConn, net.Addr, error) {
		if h.fail != nil {
			return nil, nil, h.fail
		}
		p := &memPort{in: make(chan byte), closed: make(chan struct{})}
		h.ports, h.moved = append(h.ports, p), append(h.moved, newAddress)
		return writingPort{p, h}, &net.UDPAddr{}, nil
	}, func(err error) { h.told = append(h.told, err) })
	require.NoError(t, err)
	h.Conn = conn
	return h
}

func (h *memHop) send(b byte) {
	h.t.Helper()
	_, err := h.WriteTo([]byte{b}, nil)
	require.NoError(h.t, err)
}

func (h *memHop) receive(port int) {
	h.t.Helper()
	h.ports[port].in <- 2
	n, _, err := h.ReadFrom(make([]byte, 8))
	require.NoError(h.t, err)
	require.Equal(h.t, 1, n)
}

func (h *memHop) openPorts() (open []int) {
	synctest.Wait()
	for i, p := range h.ports {
		select {
		case <-p.closed:
		default:
			open = append(open, i)
		}
	}
	return
}

func exactly(n int) Range { return Range{n, n} }

func TestH_MovesAfterPackets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := hop(t, Options{Packets: exactly(3)})
		for range 7 {
			h.send(1)
		}
		require.Len(t, h.ports, 3)
		for i, n := range []int{3, 3, 1} {
			require.Len(t, h.ports[i].sent, n)
		}
		h.receive(0) // an answer to a port that was left
		require.NoError(t, h.Close())
		require.NoError(t, h.Close())
		require.Empty(t, h.openPorts())
		_, err := h.WriteTo([]byte{1}, nil)
		require.ErrorIs(t, err, net.ErrClosed)
		_, _, err = h.ReadFrom(make([]byte, 8))
		require.ErrorIs(t, err, net.ErrClosed)
	})
}

// What arrives counts on all ports together, and the next packet sent leaves from a new one.
func TestH_MovesAfterReceived(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := hop(t, Options{Packets: exactly(100), Received: exactly(4)})
		defer h.Close()
		h.send(1)
		for range 3 {
			h.receive(0)
		}
		h.send(1)
		h.receive(0)
		require.Len(t, h.ports, 1)
		h.send(1)
		require.Len(t, h.ports, 2)
		for _, port := range []int{0, 1, 0} {
			h.receive(port)
		}
		h.send(1)
		require.Len(t, h.ports, 2)
		h.receive(1)
		h.send(1)
		require.Len(t, h.ports, 3)
	})
}

func TestH_ReceivedAndResendAreOffUnlessSet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := hop(t, Options{Packets: exactly(100)})
		defer h.Close()
		for range 50 {
			h.receive(0)
			h.send(1)
		}
		time.Sleep(time.Hour)
		synctest.Wait()
		require.Len(t, h.ports, 1)
		require.Len(t, h.ports[0].sent, 50)
	})
}

// Ports that were left and are quiet are closed while nothing is sent, but not the one that received last.
func TestH_ClosesQuietPorts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := hop(t, Options{Packets: exactly(1)})
		defer h.Close()
		for range 6 {
			h.send(1)
		}
		for _, port := range []int{4, 0, 2} {
			h.receive(port)
			time.Sleep(time.Millisecond)
		}
		time.Sleep(keep - time.Second)
		require.Len(t, h.openPorts(), 6)
		time.Sleep(time.Second + keep/2)
		require.Equal(t, []int{2, 5}, h.openPorts())
		time.Sleep(time.Hour)
		h.receive(2)
		time.Sleep(time.Millisecond)
		h.receive(5) // now the current port has the last word
		time.Sleep(2 * keep)
		h.send(1)
		time.Sleep(2 * keep)
		require.Equal(t, []int{5, 6}, h.openPorts())
	})
}

// An upload leaves many ports within the time they are kept.
func TestH_BoundsThePorts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := hop(t, Options{Packets: exactly(1)})
		defer h.Close()
		for range 20 {
			h.send(1)
		}
		time.Sleep(time.Millisecond)
		h.receive(0) // where a QUIC server goes on answering
		for range 1000 {
			h.send(1)
		}
		open := h.openPorts()
		require.LessOrEqual(t, len(open), maxLeft+1)
		require.Equal(t, 0, open[0])
		require.Equal(t, len(h.ports)-1, open[len(open)-1])
		h.receive(0)
	})
}

// Without an answer the last packet goes out again, each time from a new port after twice the wait, and then no more.
func TestH_ResendsInSilence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := hop(t, Options{Packets: exactly(100), Resend: exactly(300)})
		defer h.Close()
		h.send(7)
		time.Sleep(100 * time.Millisecond)
		h.send(8)
		time.Sleep(time.Minute)
		synctest.Wait()
		ms := time.Millisecond
		require.Equal(t, []memSent{{7, 0}, {8, 100 * ms}}, h.ports[0].sent)
		require.Len(t, h.ports, 5)
		for i, at := range []time.Duration{400 * ms, 1000 * ms, 2200 * ms, 4600 * ms} {
			require.Equal(t, []memSent{{8, at}}, h.ports[i+1].sent)
		}

		h.send(9) // in the same silence
		time.Sleep(time.Minute)
		synctest.Wait()
		require.Len(t, h.ports, 5)

		h.receive(4)
		h.send(10)
		time.Sleep(310 * ms)
		synctest.Wait()
		require.Len(t, h.ports, 6)
		require.EqualValues(t, 10, h.ports[5].sent[0].b)
	})
}

// What arrived before a packet was sent, even in the same instant, is no answer to it; what arrives after it is.
func TestH_DoesNotResendWhenAnswered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := hop(t, Options{Packets: exactly(100), Resend: exactly(300)})
		for range 20 {
			h.send(1)
			time.Sleep(200 * time.Millisecond)
			h.receive(0)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		require.Len(t, h.ports, 1)

		h.receive(0)
		h.send(2)
		time.Sleep(310 * time.Millisecond)
		synctest.Wait()
		require.Len(t, h.ports, 2)
		h.receive(1)
		time.Sleep(time.Minute)
		synctest.Wait()
		require.Len(t, h.ports, 2)
		require.Len(t, h.ports[1].sent, 1)

		h.send(3)
		h.Close()
		time.Sleep(time.Minute)
		synctest.Wait()
		require.Len(t, h.ports, 2)
	})
}

// A port that can not be opened leaves the connection where it is, and one that fails is left at the next packet.
func TestH_PortsThatFail(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := hop(t, Options{Packets: exactly(2)})
		defer h.Close()
		h.send(1)
		h.send(1)
		h.fail = errPort
		h.send(1)
		require.Equal(t, []error{errPort}, h.told)
		require.Len(t, h.ports[0].sent, 3)
		h.fail = nil
		h.send(1)
		h.send(1)
		require.Len(t, h.ports, 2)

		close(h.ports[1].in)
		synctest.Wait()
		h.send(1)
		require.Len(t, h.ports, 3)
		require.Equal(t, []int{0, 2}, h.openPorts())
	})
}

func TestH_NewAddressAfterTheInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := hop(t, Options{Packets: exactly(2), Interval: exactly(30)})
		defer h.Close()
		for range 3 {
			h.send(1)
		}
		time.Sleep(31 * time.Second)
		h.send(1)
		h.send(1)
		h.send(1)
		require.Equal(t, []bool{false, false, true, false}, h.moved)
	})
}

func TestH_Deadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := hop(t, Options{Packets: exactly(2)})
		defer h.Close()
		require.NoError(t, h.SetDeadline(time.Now().Add(time.Second)))
		_, _, err := h.ReadFrom(make([]byte, 8))
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.NoError(t, h.SetDeadline(time.Time{}))
		h.receive(0)
	})
}
