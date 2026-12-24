package v2raygrpclite

import (
	"context"
	"net"
	"net/http"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/badhttp"
	"github.com/sagernet/sing-box/common/grpcname" //H
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/http2client"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var _ adapter.V2RayMultiplexClientTransport = (*Client)(nil)

var defaultClientHeader = common.Must1(http2client.NewHeader(http.Header{
	"Content-Type": []string{"application/grpc"},
	"User-Agent":   []string{"grpc-go/1.48.0"},
	"TE":           []string{"trailers"},
}))

type Client struct {
	*http2client.Client
	request http2client.Request
	inFull  bool //H: see h_chromium.go
}

func NewClient(ctx context.Context, dialer N.Dialer, serverAddr M.Socksaddr, options option.V2RayGRPCOptions, tlsConfig tls.Config) adapter.V2RayClientTransport {
	var host string
	if tlsConfig != nil && tlsConfig.ServerName() != "" {
		host = badhttp.FormatHost(tlsConfig.ServerName())
	} else {
		host = serverAddr.String()
	}
	if tlsConfig != nil {
		if len(tlsConfig.NextProtos()) == 0 {
			tlsConfig.SetNextProtos([]string{"h2"})
		}
		dialer = tls.NewDialer(dialer, tlsConfig)
	}
	config := http2client.Config{ //H
		SendPingTimeout: time.Duration(options.IdleTimeout),
		PingTimeout:     time.Duration(options.PingTimeout),
	} //H
	header, inFull := hChromium(&config, options, tlsConfig) //H
	return &Client{
		inFull: inFull, //H
		Client: http2client.NewClient(config, //H
			http2client.NewDialFunc(dialer, serverAddr)),
		request: http2client.Request{
			Method:    http.MethodPost,
			Authority: host,
			Scheme:    "https",
			Path:      grpcname.Path(options.ServiceName), //H: Xray's custom paths, as sent on the wire
			Header:    header,                             //H
		},
	}
}

func (c *Client) DialContext(ctx context.Context) (net.Conn, error) {
	stream, _, err := c.Open(ctx, c.request)
	if err != nil {
		return nil, err
	}
	return &hClientConn{newGunConn(stream), stream}, nil //H
}

func (c *Client) MultiplexEnabled() bool {
	return !c.inFull //H
}
