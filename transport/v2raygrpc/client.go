package v2raygrpc

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/badhttp"
	"github.com/sagernet/sing-box/common/grpcname" //H
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
)

var _ adapter.V2RayClientTransport = (*Client)(nil)

type Client struct {
	ctx         context.Context
	round       *clientRound //H: ends a dial under way when the client closes
	roundAccess sync.Mutex   //H: guards round, and storing or dropping conn against Close
	dialer      N.Dialer
	serverAddr  string
	serviceName string
	streamName  string //H
	dialOptions []grpc.DialOption
	conn        atomic.Pointer[grpc.ClientConn]
	connAccess  sync.Mutex
}

func NewClient(ctx context.Context, dialer N.Dialer, serverAddr M.Socksaddr, options option.V2RayGRPCOptions, tlsConfig tls.Config) (adapter.V2RayClientTransport, error) {
	var dialOptions []grpc.DialOption
	if tlsConfig != nil {
		if len(tlsConfig.NextProtos()) == 0 {
			tlsConfig.SetNextProtos([]string{"h2"})
		}
		dialer = tls.NewDialer(dialer, tlsConfig)
		dialOptions = append(dialOptions, grpc.WithTransportCredentials(hWithMemory(NewTLSTransportCredentials(tlsConfig)))) //H
		if tlsConfig.ServerName() != "" {
			dialOptions = append(dialOptions, grpc.WithAuthority(badhttp.FormatHost(tlsConfig.ServerName())))
		}
	} else {
		dialOptions = append(dialOptions, grpc.WithTransportCredentials(hWithMemory(insecure.NewCredentials()))) //H
	}
	if options.IdleTimeout > 0 {
		dialOptions = append(dialOptions, grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                time.Duration(options.IdleTimeout),
			Timeout:             time.Duration(options.PingTimeout),
			PermitWithoutStream: options.PermitWithoutStream,
		}))
	}
	dialOptions = append(dialOptions, grpc.WithConnectParams(grpc.ConnectParams{
		Backoff: backoff.Config{
			BaseDelay:  500 * time.Millisecond,
			Multiplier: 1.5,
			Jitter:     0.2,
			MaxDelay:   19 * time.Second,
		},
		MinConnectTimeout: 5 * time.Second,
	}))
	dialOptions = append(dialOptions, grpc.WithContextDialer(func(ctx context.Context, server string) (net.Conn, error) {
		return dialer.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(server))
	}))
	dialOptions = append(dialOptions, hMemoryOptions()...) //H
	//nolint:staticcheck
	dialOptions = append(dialOptions, grpc.WithReturnConnectionError())
	serviceName, streamName := grpcname.Names(options.ServiceName) //H
	return &Client{
		ctx:         ctx,
		dialer:      dialer,
		serverAddr:  serverAddr.String(),
		serviceName: serviceName, //H: Xray's custom paths
		streamName:  streamName,  //H
		dialOptions: dialOptions,
	}, nil
}

// connect is the connection to the server, dialed when there is none.
//
// H: the dial waits until the server answers (WithReturnConnectionError blocks). It ran on the
// client's own context, which never ends, so a server that does not answer held it for good: the
// caller hung whatever its deadline, everyone after it hung behind connAccess, and gRPC went on
// redialing the dead server in the background, also after Close, which found no connection to
// close yet. Every URL test of a dead gRPC proxy left a goroutine and such a connection behind.
// The dial now ends with the caller's context, or when the client closes.
func (c *Client) connect(ctx context.Context) (*grpc.ClientConn, error) {
	conn := c.conn.Load()
	if conn != nil && conn.GetState() != connectivity.Shutdown {
		return conn, nil
	}
	c.connAccess.Lock()
	defer c.connAccess.Unlock()
	conn = c.conn.Load()
	if conn != nil && conn.GetState() != connectivity.Shutdown {
		return conn, nil
	}
	if err := ctx.Err(); err != nil { //H: its time passed while it waited for the dial before it
		return nil, context.Cause(ctx)
	}
	// the context only matters until the dial returns: gRPC ignores it from then on
	round := c.currentRound()                             //H: the round Close ends
	dialCtx, cancelDial := context.WithCancel(round.ctx)  //H
	stopPropagation := context.AfterFunc(ctx, cancelDial) //H
	//nolint:staticcheck
	conn, err := grpc.DialContext(dialCtx, c.serverAddr, c.dialOptions...)
	stopPropagation() //H
	cancelDial()      //H
	if err != nil {
		return nil, err
	}
	c.roundAccess.Lock()        //H
	if round.ctx.Err() != nil { //H: closed while it dialed
		c.roundAccess.Unlock() //H
		conn.Close()
		return nil, net.ErrClosed
	}
	c.conn.Store(conn)
	c.roundAccess.Unlock() //H
	return conn, nil
}

func (c *Client) DialContext(ctx context.Context) (net.Conn, error) {
	clientConn, err := c.connect(ctx) //H
	if err != nil {
		return nil, err
	}
	client := NewGunServiceClient(clientConn).(GunServiceCustomNameClient)
	streamCtx, cancel := context.WithCancelCause(context.WithoutCancel(ctx))
	stopPropagation := context.AfterFunc(ctx, func() {
		cancel(context.Cause(ctx))
	})
	stream, err := client.TunCustomName(streamCtx, c.serviceName, c.streamName) //H
	if err != nil {
		stopPropagation()
		cancel(err)
		return nil, err
	}
	if !stopPropagation() {
		return nil, context.Cause(ctx)
	}
	reader, err := newHReader(stream) //H
	if err != nil {                   //H
		cancel(err)     //H
		return nil, err //H
	} //H
	conn := NewGRPCConn(stream, cancel)            //H
	conn.(*GRPCClientConn).GRPCConn.hRead = reader //H
	return conn, nil                               //H
}

func (c *Client) Close() error {
	conn := c.endRound() //H: also ends a dial under way, which has no connection here to close
	if conn != nil {
		conn.Close()
	}
	return nil
}
