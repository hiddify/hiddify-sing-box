package hinvalid

import (
	"context"
	"errors"
	"github.com/sagernet/sing-box/adapter"
	"syscall"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

func newTestOutbound(t *testing.T, tag string, err error) *Outbound {
	out, e := New(context.Background(), nil, log.NewNOPFactory().Logger(), tag, option.HInvalidOptions{
		InvalidConfig: map[string]any{"type": "vmess"},
		Err:           err,
	})
	require.NoError(t, e)
	return out.(*Outbound)
}

func TestH_HInvalidBlocksEverything(t *testing.T) {
	t.Parallel()
	out := newTestOutbound(t, "broken", errors.New("bad uuid"))
	require.Equal(t, C.TypeHInvalidConfig, out.Type())
	require.Equal(t, "broken", out.Tag())
	require.Equal(t, []string{N.NetworkTCP, N.NetworkUDP}, out.Network())
	require.Equal(t, map[string]any{"type": "vmess"}, out.InvalidOptions.InvalidConfig)

	conn, err := out.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:443"))
	require.Nil(t, conn)
	require.ErrorIs(t, err, syscall.EPERM)

	conn, err = out.DialContext(context.Background(), N.NetworkUDP, M.ParseSocksaddr("example.com:53"))
	require.Nil(t, conn)
	require.ErrorIs(t, err, syscall.EPERM)

	pc, err := out.ListenPacket(context.Background(), M.ParseSocksaddr("8.8.8.8:53"))
	require.Nil(t, pc)
	require.ErrorIs(t, err, syscall.EPERM)
}

// An invalid config is failed, and its display type says why.
func TestH_HInvalidDisplayTypeIncludesError(t *testing.T) {
	t.Parallel()
	out := newTestOutbound(t, "broken", errors.New("bad uuid"))
	require.Equal(t, adapter.StatusFailed, out.Status())
	require.EqualError(t, adapter.StatusError(out), "bad uuid")
	require.Equal(t, "Invalid: bad uuid", adapter.DisplayType(out))
}

func TestH_HInvalidDisplayTypeNilError(t *testing.T) {
	t.Parallel()
	out := newTestOutbound(t, "broken", nil)
	require.Equal(t, adapter.StatusReady, out.Status())
	require.Equal(t, "Invalid", adapter.DisplayType(out))
}

// A blocked connection says why the outbound could not be created, and is still EPERM.
func TestH_HInvalidDialErrorCarriesCause(t *testing.T) {
	t.Parallel()
	cause := errors.New("start resolver pool: bind tcp on 127.0.0.1:49666: forbidden")
	out := newTestOutbound(t, "broken", cause)

	_, err := out.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:443"))
	require.ErrorIs(t, err, syscall.EPERM)
	require.ErrorIs(t, err, cause)
	require.EqualError(t, err, "operation not permitted: "+cause.Error())

	_, err = out.ListenPacket(context.Background(), M.ParseSocksaddr("8.8.8.8:53"))
	require.ErrorIs(t, err, syscall.EPERM)
	require.ErrorIs(t, err, cause)

	_, err = newTestOutbound(t, "plain", nil).DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:443"))
	require.Equal(t, syscall.EPERM, err)
}
