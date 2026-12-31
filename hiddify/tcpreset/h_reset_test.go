//go:build linux

package tcpreset

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// A server on the loopback can not be reached in this way on any system.
func TestH_FallsBackUnlessStrict(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	for _, strict := range []bool{false, true} {
		options := &Options{Method: MethodTTL, Strict: strict, KeepAlive: 5 * time.Second}
		conn, err := options.DialContext(context.Background(), net.Dialer{}, "tcp", listener.Addr().String())
		if strict {
			require.ErrorContains(t, err, "tcp-reset")
			continue
		}
		require.NoError(t, err)
		conn.Close()
	}
}

func TestH_Canceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := (&Options{Method: MethodSeq}).DialContext(ctx, net.Dialer{}, "tcp", "192.0.2.1:443")
	require.Error(t, err)
}

func TestH_OnlyIPv4(t *testing.T) {
	_, err := remoteOf("[2001:db8::1]:443")
	require.Error(t, err)
	remote, err := remoteOf("[::ffff:192.0.2.1]:443")
	require.NoError(t, err)
	require.Equal(t, "192.0.2.1:443", remote.String())
}

func TestH_LowerTTLAfterFailures(t *testing.T) {
	s := resetServerFor("test")
	require.Same(t, s, resetServerFor("test"))
	fail := func(times, want int) {
		t.Helper()
		for range times {
			s.done(false, s.current())
		}
		require.Equal(t, want, s.current())
	}
	fail(1, 0)
	s.done(true, 0)
	fail(1, 0)
	fail(1, 1)
	s.done(false, 0) // from before
	fail(1, 1)
	s.done(true, 1)
	fail(2, 2)
	fail(2, 0)
}

func TestH_DeviceOf(t *testing.T) {
	name, err := deviceOf(netip.MustParseAddr("127.0.0.1"))
	require.NoError(t, err)
	require.Equal(t, "lo", name)
	_, err = deviceOf(netip.MustParseAddr("192.0.2.1"))
	require.Error(t, err)
}

// The socket must keep its port when it connects and disconnects, and get the dialer's controls but not
// its binding to an interface.
func TestH_SocketsOfAnAttempt(t *testing.T) {
	var controls, binds int
	dialer := net.Dialer{Control: func(network, address string, conn syscall.RawConn) error {
		controls++
		return BindControl(func(string, string, syscall.RawConn) error { binds++; return nil })(network, address, conn)
	}}
	r := &resetRoute{dialer: dialer, local: netip.MustParseAddr("127.0.0.1"), device: "lo", remote: netip.MustParseAddrPort("127.0.0.1:9")}
	p, err := r.open()
	require.NoError(t, err)
	defer p.close()
	require.Equal(t, 2, controls)
	require.Zero(t, binds)
	port := func(fd int) int {
		name, err := unix.Getsockname(fd)
		require.NoError(t, err)
		return name.(*unix.SockaddrInet4).Port
	}
	bound := port(p.conn)
	require.NotZero(t, bound)
	require.Equal(t, bound, port(p.spare))
	n, errno := rawOpen(p.conn, make([]byte, 100), rawAddr([4]byte{127, 0, 0, 1}, 9))
	require.Zero(t, errno)
	require.Equal(t, 100, n)
	rawConnect(p.conn, &unix.RawSockaddrInet4{Family: unix.AF_UNSPEC})
	require.Equal(t, bound, port(p.conn))
}

// With a TUN up, the binding of the dialer decides where a connection leaves from, and the packets that
// go out before it would enter the TUN.
func TestH_RefusesAnotherRouteWithoutTheBinding(t *testing.T) {
	dialer := net.Dialer{Control: BindControl(func(_, _ string, conn syscall.RawConn) (err error) {
		conn.Control(func(fd uintptr) { err = unix.Bind(int(fd), &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 2}}) })
		return err
	})}
	r := &resetRoute{dialer: dialer, remote: netip.MustParseAddrPort("127.0.0.1:9")}
	require.ErrorContains(t, r.find(), "not from 127.0.0.2")
}
