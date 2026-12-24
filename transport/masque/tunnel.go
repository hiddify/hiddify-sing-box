package masque

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

type TunnelDevice interface {
	ReadPacket(buf []byte) (int, error)
	WritePacket(pkt []byte) error
}

type Tunnel struct {
	ctx          context.Context
	cancel       context.CancelFunc // ends the loops and a connect in progress on close
	logger       logger.ContextLogger
	options      TunnelOptions
	tunDevice    Device
	tunnelDevice TunnelDevice

	// h_connection.go: held for the fields alone, never while something waits for the network
	mtx     sync.Mutex
	conn    *connection     // the connection in use
	attempt *connectAttempt // the connect under way
	stalled *connection     // the last one, when it stalled: the next connect leaves its endpoint (h_stall.go)

	// h_connect.go
	endpointAccess sync.Mutex
	failures       map[bool]int // consecutive failed connects, per HTTP/2
	autoAccess     sync.Mutex
	http2Until     time.Time
	http2Step      int
	connected      atomic.Bool // H: a connection to the server is up; read without the lock

	lastError atomic.Pointer[error] // H: why the last connect failed, nil once one worked; see LastError
}

// IsConnected reports whether the tunnel has a connection to the server. //H
func (e *Tunnel) IsConnected() bool {
	return e.connected.Load()
}

func NewTunnel(ctx context.Context, logger logger.ContextLogger, options TunnelOptions) (*Tunnel, error) {
	if options.MTU == 0 { //H
		options.MTU = DefaultMTU //H
	} //H
	if options.MTU < DefaultMTU || options.MTU > 9000 { //H
		return nil, E.New("MASQUE mtu must be between ", DefaultMTU, " and 9000") //H
	} //H
	deviceOptions := DeviceOptions{
		Context:    ctx,
		Logger:     logger,
		Handler:    options.Handler,
		UDPTimeout: options.UDPTimeout,
		MTU:        options.MTU, //H
		Address:    options.Address,
	}
	tunDevice, err := NewDevice(deviceOptions)
	if err != nil {
		return nil, E.Cause(err, "create MASQUE device")
	}
	ctx, cancel := context.WithCancel(ctx)
	return &Tunnel{
		ctx:          ctx,
		cancel:       cancel,
		logger:       logger,
		options:      options,
		tunDevice:    tunDevice,
		tunnelDevice: NewNetstackAdapter(tunDevice),
		failures:     make(map[bool]int),
	}, nil
}

func (e *Tunnel) Start(resolve bool) error {
	if resolve {
		err := e.tunDevice.Start()
		if err != nil {
			return err
		}
		go e.maintainTunnel()
	}
	return nil
}

func (e *Tunnel) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !destination.Addr.IsValid() {
		return nil, E.Cause(os.ErrInvalid, "invalid non-IP destination")
	}
	return e.tunDevice.DialContext(ctx, network, destination)
}

func (e *Tunnel) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if !destination.Addr.IsValid() {
		return nil, E.Cause(os.ErrInvalid, "invalid non-IP destination")
	}
	return e.tunDevice.ListenPacket(ctx, destination)
}

func (e *Tunnel) Close() error {
	e.cancel() // ends a connect under way; what it still makes, it closes itself
	if conn, _ := e.detach(); conn != nil {
		conn.close()
	}
	return e.tunDevice.Close()
}

func (e *Tunnel) maintainTunnel() {
	go func() {
		buf := make([]byte, e.options.MTU) //H: a packet as large as the MTU, not cut at 1280
		for e.ctx.Err() == nil {
			n, err := e.tunnelDevice.ReadPacket(buf)
			if err != nil {
				if e.ctx.Err() != nil {
					// closed: the device read fails at once, so going on would spin
					return
				}
				e.logger.ErrorContext(e.ctx, fmt.Errorf("failed to read from TUN device: %v", err))
				continue
			}
			conn, err := e.connection()
			if err != nil {
				return
			}
			conn.stall.sent() //H
			icmp, err := conn.ipConn.WritePacket(buf[:n])
			if err != nil {
				if errors.As(err, new(*connectip.CloseError)) {
					if ok := e.drop(conn); ok {
						e.logger.ErrorContext(e.ctx, fmt.Errorf("connection closed while writing to IP connection: %w", err))
					}
					continue
				}
				e.logger.ErrorContext(e.ctx, fmt.Errorf("Error writing to IP connection: %v, continuing...", err))
				continue
			}
			if len(icmp) > 0 {
				if err := e.tunnelDevice.WritePacket(icmp); err != nil {
					if errors.As(err, new(*connectip.CloseError)) {
						e.logger.ErrorContext(e.ctx, fmt.Errorf("connection closed while writing ICMP to TUN device: %v", err))
						continue
					}
					e.logger.ErrorContext(e.ctx, fmt.Errorf("Error writing ICMP to TUN device: %v, continuing...", err))
				}
			}
		}
	}()
	go func() {
		buf := make([]byte, e.options.MTU) //H: a packet as large as the MTU, not cut at 1280
		for e.ctx.Err() == nil {
			conn, err := e.connection()
			if err != nil {
				return
			}
			n, err := conn.ipConn.ReadPacket(buf, true)
			if err != nil {
				if conn.http2 || errors.As(err, new(*connectip.CloseError)) {
					if ok := e.drop(conn); ok {
						e.logger.ErrorContext(e.ctx, fmt.Errorf("connection closed while reading from IP connection: %v", err))
					}
					continue
				}
				e.logger.ErrorContext(e.ctx, fmt.Errorf("Error reading from IP connection: %v, continuine...", err))
				continue
			}
			if conn.stall.received(buf[:n]) { //H: the answer to a query of the stall watch
				continue //H
			} //H
			if err := e.tunnelDevice.WritePacket(buf[:n]); err != nil {
				continue
			}
		}
	}()
	<-e.ctx.Done()
}
