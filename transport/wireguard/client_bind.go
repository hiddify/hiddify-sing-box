package wireguard

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/wireguard-go/conn"
)

var _ conn.Bind = (*ClientBind)(nil)

type ClientBind struct {
	ctx                 context.Context
	logger              logger.Logger
	bindCtx             context.Context
	bindDone            context.CancelFunc
	dialer              N.Dialer
	reservedAccess      sync.RWMutex
	reservedForEndpoint map[netip.AddrPort][3]uint8
	connAccess          sync.Mutex
	conn                atomic.Pointer[wireConn]
	done                chan struct{}
	destination         M.Socksaddr
	reserved            [3]uint8
	connected           bool   //H
	onReconnect         func() //H: the connection through the dialer was made again
	dialing             *hDial //H: the dial on its way, see h_client_bind_dial.go
	aborted             bool   //H: closed for good, see hAbort
}

func NewClientBind(ctx context.Context, logger logger.Logger, dialer N.Dialer, destination M.Socksaddr, reserved [3]uint8) *ClientBind {
	// done is closed while the bind is not open, and Open makes a new one. A bind starts not open:
	// the device exists, and the fallback or the MTU discovery may send a handshake through it,
	// before it is brought up. A send then ends with net.ErrClosed, as it does on a closed bind,
	// and does not dial with the context that only Open makes.
	notOpen := make(chan struct{}) //H
	close(notOpen)                 //H
	return &ClientBind{
		ctx:                 ctx,
		logger:              logger,
		dialer:              dialer,
		reservedForEndpoint: make(map[netip.AddrPort][3]uint8),
		done:                notOpen, //H
		destination:         destination,
		reserved:            reserved,
	}
}

func (c *ClientBind) connect() (*wireConn, error) {
	serverConn := c.conn.Load()
	if serverConn != nil {
		select {
		case <-serverConn.done:
		default:
			return serverConn, nil
		}
	}
	return c.hConnect() //H: dialed with no lock held, see h_client_bind_dial.go
}

func (c *ClientBind) Open(port uint16) (fns []conn.ReceiveFunc, actualPort uint16, err error) {
	c.connAccess.Lock()         //H: done is also closed by hAbort
	defer c.connAccess.Unlock() //H
	if c.aborted {              //H
		return nil, 0, net.ErrClosed //H
	} //H
	// H: a bind whose context ended cannot be opened again. Checked before done: a bind that is
	// not open has both closed, and a select over the two takes either.
	if err = c.ctx.Err(); err != nil { //H
		return nil, 0, err //H
	} //H
	select {
	case <-c.done:
		c.done = make(chan struct{})
	default:
	}
	c.bindCtx, c.bindDone = context.WithCancel(c.ctx)
	return []conn.ReceiveFunc{c.receive}, 0, nil
}

func (c *ClientBind) receive(slab []byte, packets []conn.ReceivedPacket) (int, error) {
	udpConn, err := c.connect()
	if err != nil {
		select {
		case <-c.done:
			return 0, net.ErrClosed
		default:
		}
		c.logger.Error(E.Cause(err, "connect to server"))
		select {
		case <-c.done:
			return 0, net.ErrClosed
		case <-time.After(time.Second):
		}
		return 0, nil
	}
	n, addr, err := udpConn.ReadFrom(slab)
	if err != nil {
		select {
		case <-c.done:
			return 0, net.ErrClosed
		default:
		}
		if udpConn.Close() != nil {
			return 0, nil
		}
		c.logger.Error(E.Cause(err, "read packet"))
		select {
		case <-c.done:
			return 0, net.ErrClosed
		case <-time.After(time.Second):
		}
		return 0, nil
	}
	source := M.SocksaddrFromNet(addr).Unwrap().AddrPort()
	if n > 3 {
		c.reservedAccess.RLock()
		reserved, loaded := c.reservedForEndpoint[source]
		c.reservedAccess.RUnlock()
		if !loaded {
			reserved = c.reserved
		}
		if reserved != [3]uint8{} {
			clear(slab[1:4])
		}
	}
	packets[0] = conn.ReceivedPacket{Size: n, Endpoint: remoteEndpoint(source)}
	return 1, nil
}

func (c *ClientBind) Close() error {
	c.connAccess.Lock()         //H: before done, which hAbort closes too
	defer c.connAccess.Unlock() //H
	select {
	case <-c.done:
	default:
		close(c.done)
	}
	if c.bindDone != nil {
		c.bindDone()
	}
	common.Close(common.PtrOrNil(c.conn.Load())) //H: connAccess is held since the top
	return nil
}

func (c *ClientBind) SetMark(mark uint32) error {
	return nil
}

func (c *ClientBind) Send(bufs [][]byte, ep conn.Endpoint, offset int) error {
	udpConn, err := c.connect()
	if err != nil {
		c.hWaitAfterFailure() //H: ends when the bind closes: the device's locks are held here
		return err
	}
	destination := netip.AddrPort(ep.(remoteEndpoint))
	for _, buf := range bufs {
		if offset > 0 {
			buf = buf[offset:]
		}
		if len(buf) > 3 {
			c.reservedAccess.RLock()
			reserved, loaded := c.reservedForEndpoint[netip.AddrPortFrom(destination.Addr().Unmap(), destination.Port())]
			c.reservedAccess.RUnlock()
			if !loaded {
				reserved = c.reserved
			}
			if reserved != [3]uint8{} {
				copy(buf[1:4], reserved[:])
			}
		}
		_, err = udpConn.WriteTo(buf, M.SocksaddrFromNetIP(destination).UDPAddr())
		if err != nil {
			udpConn.Close()
			return err
		}
	}
	return nil
}

// SendWithoutModify sends packets as they are, without writing the reserved bytes; the
// hiddify wireguard-go fork uses it for Noise fake packets. //H
func (c *ClientBind) SendWithoutModify(bufs [][]byte, ep conn.Endpoint, offset int) error {
	udpConn, err := c.connect()
	if err != nil {
		c.hWaitAfterFailure() //H: ends when the bind closes: the device's locks are held here
		return err
	}
	destination := netip.AddrPort(ep.(remoteEndpoint))
	for _, buf := range bufs {
		if offset > 0 {
			buf = buf[offset:]
		}
		_, err = udpConn.WriteTo(buf, M.SocksaddrFromNetIP(destination).UDPAddr())
		if err != nil {
			udpConn.Close()
			return err
		}
	}
	return nil
}

func (c *ClientBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return remoteEndpoint(ap), nil
}

func (c *ClientBind) BatchSize() int {
	return 1
}

func (c *ClientBind) SetReservedForEndpoint(destination netip.AddrPort, reserved [3]byte) {
	c.reservedAccess.Lock()
	c.reservedForEndpoint[netip.AddrPortFrom(destination.Addr().Unmap(), destination.Port())] = reserved
	c.reservedAccess.Unlock()
}

type wireConn struct {
	net.PacketConn
	access sync.Mutex
	done   chan struct{}
	cancel context.CancelFunc //H: ends the context it was dialed with
}

func (w *wireConn) Close() error {
	w.access.Lock()
	defer w.access.Unlock()
	select {
	case <-w.done:
		return net.ErrClosed
	default:
	}
	w.PacketConn.Close()
	close(w.done)
	if w.cancel != nil { //H
		w.cancel() //H
	} //H
	return nil
}

var _ conn.Endpoint = (*remoteEndpoint)(nil)

type remoteEndpoint netip.AddrPort

func (e remoteEndpoint) ClearSrc() {
}

func (e remoteEndpoint) SrcToString() string {
	return ""
}

func (e remoteEndpoint) DstToString() string {
	return netip.AddrPort(e).String()
}

func (e remoteEndpoint) DstToBytes() []byte {
	b, _ := netip.AddrPort(e).MarshalBinary()
	return b
}

func (e remoteEndpoint) DstIP() netip.Addr {
	return netip.AddrPort(e).Addr()
}

func (e remoteEndpoint) SrcIP() netip.Addr {
	return netip.Addr{}
}
