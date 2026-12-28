//go:build unix

package dialer

import (
	"context"
	"net"
	"syscall"
	"testing"

	"github.com/sagernet/sing-box/hiddify/decoy222"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// The hop probes of decoy222 leave through the outbound's own dialer (its interface, its mark, its
// VPN protection) with the TTL they ask for.
func TestH_Decoy222ProbesThroughTheDialer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	dialer, err := NewDefault(context.Background(), option.DialerOptions{})
	require.NoError(t, err)
	var controlled int
	dialer.dialer.Control = control.Append(dialer.dialer.Control, func(string, string, syscall.RawConn) error {
		controlled++
		return nil
	})
	conn, err := dialer.DialContext(decoy222.ContextWithProbeTTL(context.Background(), 9), "tcp", M.SocksaddrFromNet(listener.Addr()))
	require.NoError(t, err)
	defer conn.Close()
	require.Equal(t, 1, controlled)
	tcpConn, isTCP := common.Cast[*net.TCPConn](conn)
	require.True(t, isTCP)
	raw, err := tcpConn.SyscallConn()
	require.NoError(t, err)
	var ttl int
	require.NoError(t, raw.Control(func(fd uintptr) { ttl, err = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL) }))
	require.NoError(t, err)
	require.Equal(t, 9, ttl)
}

func TestH_Decoy222RefusesFastOpen(t *testing.T) {
	_, err := withTLSFragment(&option.FinalMaskOptions{TCP: []option.FinalMaskItem{{Type: "decoy222", Settings: []byte(`{"mode":"a.example"}`)}}}, option.TLSFragmentOptions{}, true)
	require.ErrorContains(t, err, "decoy222")
}
