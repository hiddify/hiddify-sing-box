package mieru

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mieruclient "github.com/enfein/mieru/v3/apis/client"
	mierupb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/stretchr/testify/require"
)

func TestH_TCPFragmentOptions(t *testing.T) {
	t.Parallel()
	parse := func(content string) (*mierupb.TrafficPattern, *mierupb.TrafficPattern, error) {
		var out option.MieruOutboundOptions
		require.NoError(t, json.Unmarshal([]byte(`{"server": "127.0.0.1", "username": "u", "password": "p",
			"portBindings": [{"protocol": "TCP", "port": 1}]`+content+`}`), &out))
		client, clientErr := buildMieruClientConfig(out, mieruDialer{})
		var in option.MieruInboundOptions
		require.NoError(t, json.Unmarshal([]byte(`{"users": [{"username": "u", "password": "p"}],
			"portBindings": [{"protocol": "TCP", "port": 1}]`+content+`}`), &in))
		server, _, serverErr := buildMieruServerConfig(context.Background(), in)
		if clientErr != nil || serverErr != nil {
			require.Error(t, clientErr)
			require.Error(t, serverErr)
			return nil, nil, clientErr
		}
		return client.Profile.TrafficPattern, server.Config.TrafficPattern, nil
	}

	client, server, err := parse("")
	require.NoError(t, err)
	require.Nil(t, client, "an old config keeps mieru's own pattern")
	require.Nil(t, server)

	client, server, err = parse(`, "tcp_fragment": {"enabled": true}`)
	require.NoError(t, err)
	for _, pattern := range []*mierupb.TrafficPattern{client, server} {
		require.True(t, pattern.GetTcpFragment().GetEnable())
		require.NotNil(t, pattern.GetTcpFragment().Target, "mieru would pick one by the host name")
		require.Equal(t, mierupb.TCPFragmentTarget_TCP_FRAGMENT_TARGET_SESSION, pattern.GetTcpFragment().GetTarget())
	}

	client, _, err = parse(`, "tcp_fragment": {"enabled": true, "target": "first_write", "max_sleep_ms": 20, "min_len": 8, "max_len": 64, "max_fragments": 4}`)
	require.NoError(t, err)
	fragment := client.GetTcpFragment()
	require.Equal(t, mierupb.TCPFragmentTarget_TCP_FRAGMENT_TARGET_FIRST_WRITE, fragment.GetTarget())
	require.Equal(t, []int32{20, 8, 64, 4}, []int32{fragment.GetMaxSleepMs(), fragment.GetMinLen(), fragment.GetMaxLen(), fragment.GetMaxFragments()})

	for _, bad := range []string{
		`"target": "all"`, `"max_sleep_ms": 101`, `"max_sleep_ms": -1`, `"min_len": 1025`, `"max_len": 1025`,
		`"min_len": 20, "max_len": 10`, `"max_fragments": 1`, `"max_fragments": 17`,
	} {
		_, _, err = parse(`, "tcp_fragment": {"enabled": true, ` + bad + `}`)
		require.ErrorContains(t, err, "tcp_fragment", bad)
	}
}

// hCountingDialer keeps the size of every write on the connections it opens.
type hCountingDialer struct {
	mieruDialer
	access sync.Mutex
	sizes  []int
}

func (d *hCountingDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := d.mieruDialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return &hCountingConn{conn, d}, nil
}

type hCountingConn struct {
	net.Conn
	dialer *hCountingDialer
}

func (c *hCountingConn) Write(b []byte) (int, error) {
	c.dialer.access.Lock()
	c.dialer.sizes = append(c.dialer.sizes, len(b))
	c.dialer.access.Unlock()
	return c.Conn.Write(b)
}

// The first segment of the client goes out in pieces, and the data arrives whole whichever side splits.
func TestH_TCPFragmentIsSent(t *testing.T) {
	fragment := &option.MieruTCPFragment{Enabled: true, Target: "first_write", MinLen: 5, MaxLen: 9, MaxFragments: 4}
	require.Equal(t, 1, hWritesBeforeReply(t, nil, nil))
	require.Equal(t, 4, hWritesBeforeReply(t, fragment, nil))
	require.Equal(t, 4, hWritesBeforeReply(t, fragment, fragment))
	require.Equal(t, 1, hWritesBeforeReply(t, &option.MieruTCPFragment{MinLen: 5, MaxLen: 9}, fragment))
}

// hWritesBeforeReply is how many writes the client opened its connection with, after a round trip.
func hWritesBeforeReply(t *testing.T, clientFragment, serverFragment *option.MieruTCPFragment) int {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	logger := log.NewNOPFactory().Logger()
	port := freeTCPPort(t)
	in, err := NewInbound(ctx, &echoRouter{}, logger, "in", option.MieruInboundOptions{
		Users:        []option.MieruUser{{Name: "alice", Password: "secret"}},
		PortBindings: []option.MieruPortBinding{{Protocol: "TCP", Port: port}},
		TCPFragment:  serverFragment,
	})
	require.NoError(t, err)
	require.NoError(t, htest.Start(in, adapter.StartStateStart))
	defer htest.Close(in)

	dialer := &hCountingDialer{mieruDialer: mieruDialer{dialer: N.SystemDialer}}
	config, err := buildMieruClientConfig(option.MieruOutboundOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1"},
		PortBindings:  []option.MieruPortBinding{{Protocol: "TCP", Port: port}},
		UserName:      "alice",
		Password:      "secret",
		TCPFragment:   clientFragment,
	}, dialer.mieruDialer)
	require.NoError(t, err)
	config.Dialer = dialer
	client := mieruclient.NewClient()
	require.NoError(t, client.Store(config))
	require.NoError(t, client.Start())
	defer client.Stop()

	destination, err := socksAddrToNetAddrSpec(M.ParseSocksaddr("10.0.0.1:4242"), "tcp")
	require.NoError(t, err)
	conn, err := client.DialContext(ctx, destination) // returns with the server's answer to the first segment
	require.NoError(t, err)
	defer conn.Close()
	dialer.access.Lock()
	writes := len(dialer.sizes)
	for i, size := range dialer.sizes[:writes-1] {
		require.True(t, size >= 5 && size <= 9, "piece %d has %d bytes", i, size)
	}
	dialer.access.Unlock()
	payload := make([]byte, 100000)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	go conn.Write(payload)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(8*time.Second)))
	reply := make([]byte, len(payload))
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, payload, reply)
	return writes
}
