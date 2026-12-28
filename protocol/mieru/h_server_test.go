package mieru

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/enfein/mieru/v3/pkg/appctl/appctlcommon"
	"github.com/stretchr/testify/require"
)

// A session that never says where it wants to go does not keep the others waiting.
func TestH_MieruSilentSessionHoldsNobodyUp(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), requestTimeout/2)
	defer cancel()
	logger := log.NewNOPFactory().Logger()
	port := freeTCPPort(t)
	in, err := NewInbound(ctx, &echoRouter{}, logger, "mieru-in", option.MieruInboundOptions{
		Users:        []option.MieruUser{{Name: "alice", Password: "secret"}, {Name: "bob", Password: "secret"}},
		PortBindings: []option.MieruPortBinding{{Protocol: "TCP", Port: port}},
	})
	require.NoError(t, err)
	require.NoError(t, htest.Start(in, adapter.StartStateStart))
	defer htest.Close(in)
	options := func(user string) option.MieruOutboundOptions {
		return option.MieruOutboundOptions{
			ServerOptions: option.ServerOptions{Server: "127.0.0.1"},
			PortBindings:  []option.MieruPortBinding{{Protocol: "TCP", Port: port}},
			UserName:      user,
			Password:      "secret",
		}
	}

	config, err := buildMieruClientConfig(options("bob"), mieruDialer{dialer: N.SystemDialer})
	require.NoError(t, err)
	mux, err := appctlcommon.NewClientMuxFromProfile(config.Profile, config.Dialer, config.PacketDialer, config.Resolver, config.DNSConfig)
	require.NoError(t, err)
	defer mux.Close()
	for range 3 {
		silent, err := mux.DialContext(ctx)
		require.NoError(t, err)
		defer silent.Close()
		_, err = silent.Write([]byte{5}) // the session is open, the request is not whole
		require.NoError(t, err)
	}
	time.Sleep(100 * time.Millisecond) // they come first

	out, err := NewOutbound(ctx, &echoRouter{}, logger, "mieru-out", options("alice"))
	require.NoError(t, err)
	defer out.(*Outbound).Close()
	conn, err := out.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("10.0.0.1:4242"))
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(requestTimeout/2)))
	_, err = conn.Write([]byte("ping"))
	require.NoError(t, err)
	reply := make([]byte, 4)
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, "ping", string(reply))
}
