package box_test

import (
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// An outbound with finalmask dials through the Xray masks: the first packet reaches the server
// in fragments and the connection still works end to end.
func TestH_OutboundFinalMask(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	reads := make(chan int, 64)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4096)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				close(reads)
				return
			}
			reads <- n
			conn.Write(buf[:n])
		}
	}()

	config := `{
		"log": {"disabled": true},
		"outbounds": [{
			"type": "direct",
			"tag": "masked",
			"finalmask": {"tcp": [{"type": "fragment", "settings": {"packets": "1-1", "length": "2-4", "delay": "5"}}]}
		}]
	}`
	ctx := include.Context(context.Background())
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(config))
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	require.NoError(t, err)
	defer instance.Close()
	require.NoError(t, instance.Start())

	outbound, loaded := instance.Outbound().Outbound("masked")
	require.True(t, loaded)
	dialCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := outbound.DialContext(dialCtx, N.NetworkTCP, M.SocksaddrFromNet(listener.Addr()))
	require.NoError(t, err)
	defer conn.Close()

	payload := []byte("0123456789abcdef")
	_, err = conn.Write(payload)
	require.NoError(t, err)
	got := make([]byte, len(payload))
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = io.ReadFull(conn, got)
	require.NoError(t, err)
	require.Equal(t, payload, got)
	require.LessOrEqual(t, <-reads, 4, "the first packet must arrive fragmented")
}

func TestH_OutboundFinalMaskInvalid(t *testing.T) {
	ctx := include.Context(context.Background())
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(`{"outbounds":[{"type":"direct","tag":"d","finalmask":{"tcp":[{"type":"noise"}]}}]}`))
	require.NoError(t, err)
	_, err = box.New(box.Options{Context: ctx, Options: options})
	require.ErrorContains(t, err, "finalmask.tcp[0]")
}

// An inbound with the tcp masks of its clients. Xray's own clients are in TestH_XrayMaskedClients.
func TestH_InboundFinalMaskTCP(t *testing.T) {
	echo := hStartEcho(t)
	for _, masks := range hServerMasks {
		if !masks.tcp {
			continue
		}
		t.Run(masks.name, func(t *testing.T) {
			serverPort, mixedPort := hFreeTCPPort(t), hFreeTCPPort(t)
			hStartInteropBox(t, `{"log": {"disabled": true}, "outbounds": [{"type": "direct"}],
				"inbounds": [{"type": "vless", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(serverPort)+`, "users": [{"uuid": "`+hInteropUUID+`"}], "finalmask": `+masks.config+`}]}`, nil)
			hStartInteropBox(t, `{"log": {"disabled": true}, "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(mixedPort)+`}],
				"outbounds": [{"type": "vless", "server": "127.0.0.1", "server_port": `+strconv.Itoa(serverPort)+`, "uuid": "`+hInteropUUID+`", "finalmask": `+masks.config+`}]}`, nil)
			hEchoThroughSOCKS(t, mixedPort, echo)
		})
	}
	ctx := include.Context(context.Background())
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(`{"log": {"disabled": true}, "outbounds": [{"type": "direct"}],
		"inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(hFreeTCPPort(t))+`, "finalmask": {"tcp": [{"type": "proxy-protocol"}, {"type": "sudoku", "settings": {"password": "secret"}}]}}]}`))
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	require.NoError(t, err)
	defer instance.Close()
	require.ErrorContains(t, instance.Start(), "has to be the last mask")
}

// hServerMasks are masks that both ends need. The same JSON is Xray's: "sudoku" that of the
// versions up to 26.12.22, "tsudoku" that of the later ones.
var hServerMasks = []struct {
	name   string
	tcp    bool
	config string
}{
	{"sudoku", true, `{"tcp": [{"type": "sudoku", "settings": {"password": "secret", "ascii": "prefer_entropy"}}]}`},
	{"tsudoku", true, `{"tcp": [{"type": "tsudoku", "settings": {"password": "` + hInteropUUID + `", "paddingRate": 0.2}}]}`},
	{"tsudoku-low-entropy", true, `{"tcp": [{"type": "tsudoku", "settings": {"password": "` + hInteropUUID + `", "lowEntropy": true}}]}`},
	{"header-custom", true, `{"tcp": [{"type": "header-custom", "settings": {"clients": [[{"packet": [71, 69, 84, 32]}]], "servers": [[{"packet": [72, 84, 84, 80]}]]}}]}`},
	{"xmc", true, `{"tcp": [{"type": "xmc", "settings": {"hostname": "mc.example.com", "password": "secret", "profiles": [{"username": "TestUser", "uuid": "00112233-4455-6677-8899-aabbccddeeff", "texturesValue": "dGV4dHVyZXM=", "texturesSignature": "c2lnbmF0dXJl"}]}}]}`},
	{"proxy-protocol", true, `{"tcp": [{"type": "tsudoku", "settings": {"password": "` + hInteropUUID + `"}}, {"type": "proxy-protocol"}]}`},
	{"salamander", false, `{"udp": [{"type": "salamander", "settings": {"password": "secret"}}]}`},
	{"tsudoku-udp", false, `{"udp": [{"type": "tsudoku", "settings": {"password": "` + hInteropUUID + `", "paddingRate": 0.2}}]}`},
	{"mkcp-legacy", false, `{"udp": [{"type": "mkcp-legacy", "settings": {"header": "srtp"}}]}`},
	{"two", false, `{"udp": [{"type": "salamander", "settings": {"password": "secret"}}, {"type": "mkcp-legacy", "settings": {"value": "secret"}}]}`},
}
