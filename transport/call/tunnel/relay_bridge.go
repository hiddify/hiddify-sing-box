package tunnel

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	C "github.com/sagernet/sing-box/constant" //H
	"github.com/sagernet/sing-box/transport/call/common"
	"github.com/sagernet/sing-box/transport/internal/recvqueue" //H
	E "github.com/sagernet/sing/common/exceptions"              //H
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network" //H
)

type RelayBridge struct {
	tunnelMu   sync.RWMutex
	tunnel     DataTunnel
	conns      sync.Map
	udpClients sync.Map         // a joiner's *udpFlow, a creator's *creatorUDPConn //H
	received   *recvqueue.Group //H: what the connections did not read yet
	nextID     atomic.Uint32
	logger     logger.ContextLogger
	mode       string
	readBuf    int
	ready      chan struct{}
	done       chan struct{} //H
	once       sync.Once
	closed     atomic.Bool
	accept     AcceptHandlers // Hiddify: a creator's, set when the bridge is made and never changed

	onPeerConfigMu sync.Mutex
	onPeerConfig   func(fps, batch, trackCount int)

	onConfigAckMu sync.Mutex
	onConfigAck   func()
}

// AcceptHandlers take the connections that arrive through a creator's bridge.
//
// Hiddify: they are given when the bridge is made. They were set on the bridge the connect
// returned, so the bridge of a session nobody waited for any more, or one that got its first
// message before the inbound had set them, had none and dialed each destination itself, past the
// router and its route rules. A creator's bridge no longer dials: a connection it has no handler
// for is refused.
type AcceptHandlers struct {
	TCP func(conn net.Conn, destination string)
	UDP func(conn net.Conn, destination string)
}

// NewJoinerBridge is the bridge of the side that dials through the call.
func NewJoinerBridge(tunnel DataTunnel, logger logger.ContextLogger) *RelayBridge {
	return newRelayBridge(tunnel, "joiner", AcceptHandlers{}, logger)
}

// NewCreatorBridge is the bridge of the side that takes the connections of the call: each goes
// to accept.
func NewCreatorBridge(tunnel DataTunnel, accept AcceptHandlers, logger logger.ContextLogger) *RelayBridge {
	return newRelayBridge(tunnel, "creator", accept, logger)
}

func newRelayBridge(tunnel DataTunnel, mode string, accept AcceptHandlers, logger logger.ContextLogger) *RelayBridge {
	rb := &RelayBridge{
		tunnel: tunnel,
		logger: logger,
		mode:   mode,
		accept: accept,
		ready:  make(chan struct{}),
		done:   make(chan struct{}), //H

		received: recvqueue.NewGroup(), //H
	}
	tunnel.SetOnData(rb.handleTunnelData)
	tunnel.SetOnClose(rb.handleTunnelClose)
	return rb
}

func (rb *RelayBridge) SetOnPeerConfig(fn func(fps, batch, trackCount int)) {
	rb.onPeerConfigMu.Lock()
	rb.onPeerConfig = fn
	rb.onPeerConfigMu.Unlock()
}

func (rb *RelayBridge) SetOnConfigAck(fn func()) {
	rb.onConfigAckMu.Lock()
	rb.onConfigAck = fn
	rb.onConfigAckMu.Unlock()
}

func (rb *RelayBridge) DialContext(ctx context.Context, destination string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, C.TCPTimeout) //H: a dial of the router has no deadline
	defer cancel()                                        //H
	if rb.closed.Load() {
		return nil, fmt.Errorf("relay: bridge already closed")
	}
	if M.ParseSocksaddr(destination).IsIPv6() {
		return nil, fmt.Errorf("relay: network unreachable (ipv6): %s", common.MaskAddr(destination))
	}
	select {
	case <-rb.ready:
	case <-rb.done: //H
		return nil, errTunnelClosed //H
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	id := rb.nextID.Add(1)
	tc := newTunnelConn(id, rb)
	rb.conns.Store(id, tc)
	rb.logger.Debug(fmt.Sprintf("relay: DIAL %d -> %s", id, common.MaskAddr(destination)))
	rb.send(id, MsgConnect, []byte(destination))
	select {
	case err := <-tc.rdy:
		if err != nil {
			rb.conns.Delete(id)
			return nil, err
		}
		return tc, nil
	case <-tc.closeCh: //H: the tunnel or the other side closed it
		select { //H
		case err := <-tc.rdy: //H: it was connected before that, and may have sent something
			if err == nil { //H
				return tc, nil //H
			} //H
			return nil, err //H
		default: //H
			return nil, errTunnelClosed //H
		} //H
	case <-rb.done: //H
		tc.Close()                  //H
		return nil, errTunnelClosed //H
	case <-ctx.Done():
		tc.Close() //H
		return nil, ctx.Err()
	}
}

func (rb *RelayBridge) ListenPacket(ctx context.Context, destination string) (N.NetPacketConn, error) { //H
	if rb.closed.Load() {
		return nil, fmt.Errorf("relay: bridge already closed")
	}
	if M.ParseSocksaddr(destination).IsIPv6() {
		return nil, fmt.Errorf("relay: network unreachable (ipv6): %s", common.MaskAddr(destination))
	}
	select {
	case <-rb.ready:
	case <-rb.done: //H
		return nil, errTunnelClosed //H
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return newPacketConn(rb), nil //H
}

var errTunnelClosed = E.New("relay: the tunnel closed") //H

// holdsBack tells whether the tunnel's reader may wait for the reader of a connection, which slows //H
// the other side down. Plain video does not wait for anybody: its frames would be lost meanwhile. //H
func (rb *RelayBridge) holdsBack() bool { //H
	tunnel, ok := rb.currentTunnel().(interface{ HoldsBack() bool }) //H
	return ok && tunnel.HoldsBack()                                  //H
} //H

func (rb *RelayBridge) Reset() {
	rb.closeAll()
}

func (rb *RelayBridge) Close() {
	if !rb.closed.CompareAndSwap(false, true) {
		return
	}
	close(rb.done) //H
	rb.closeAll()
}

func (rb *RelayBridge) MarkReady() {
	rb.once.Do(func() { close(rb.ready) })
}

func (rb *RelayBridge) currentTunnel() DataTunnel {
	rb.tunnelMu.RLock()
	defer rb.tunnelMu.RUnlock()
	return rb.tunnel
}

func (rb *RelayBridge) SwapTunnel(newTunnel DataTunnel) {
	rb.tunnelMu.Lock()
	rb.tunnel = newTunnel
	rb.tunnelMu.Unlock()
	newTunnel.SetOnData(rb.handleTunnelData)
	newTunnel.SetOnClose(rb.handleTunnelClose)
	rb.closeAll()
}

func (rb *RelayBridge) IsClosed() bool {
	return rb.closed.Load()
}

func (rb *RelayBridge) handleTunnelClose() {
	rb.closeAll()
}

func (rb *RelayBridge) closeAll() {
	var ids []uint32
	rb.conns.Range(func(key, value any) bool {
		if id, ok := key.(uint32); ok {
			ids = append(ids, id)
		}
		if c, ok := value.(net.Conn); ok {
			c.Close()
		}
		rb.conns.Delete(key)
		return true
	})
	udpCount := 0
	rb.udpClients.Range(func(key, value any) bool {
		udpCount++
		switch uc := value.(type) {
		case *udpFlow: //H
			uc.conn.queue.close() //H
		case *creatorUDPConn: // Hiddify: was left open, its reader waiting for good
			uc.queue.close() //H
		}
		rb.udpClients.Delete(key)
		return true
	})
	rb.logger.Debug(fmt.Sprintf("relay: closeAll mode=%s tcp=%d udp=%d ids=%v nextID=%d", rb.mode, len(ids), udpCount, ids, rb.nextID.Load()))
}

func (rb *RelayBridge) send(connID uint32, msgType byte, payload []byte) {
	frame := EncodeFrame(connID, msgType, payload)
	rb.currentTunnel().SendData(frame)
}

func (rb *RelayBridge) handleTunnelData(data []byte) {
	DecodeFrames(data, func(connID uint32, msgType byte, payload []byte) {
		if connID == ControlConnID && msgType == MsgConfig {
			fps, batch, trackCount, ok := DecodeVP8Config(payload)
			if !ok {
				return
			}
			if rb.mode == "creator" {
				rb.logger.Debug(fmt.Sprintf("relay: peer requested vp8 pacing fps=%d batch=%d trackCount=%d", fps, batch, trackCount))
				rb.currentTunnel().Reconfigure(fps, batch)
				rb.send(ControlConnID, MsgConfigAck, nil)
				rb.onPeerConfigMu.Lock()
				cb := rb.onPeerConfig
				rb.onPeerConfigMu.Unlock()
				if cb != nil {
					cb(fps, batch, trackCount)
				}
			}
			return
		}
		if connID == ControlConnID && msgType == MsgConfigAck {
			if rb.mode == "joiner" {
				rb.onConfigAckMu.Lock()
				cb := rb.onConfigAck
				rb.onConfigAckMu.Unlock()
				if cb != nil {
					cb()
				}
			}
			return
		}
		switch rb.mode {
		case "joiner":
			rb.handleJoinerMessage(connID, msgType, payload)
		case "creator":
			rb.handleCreatorMessage(connID, msgType, payload)
		}
	})
}

func (rb *RelayBridge) handleJoinerMessage(connID uint32, msgType byte, payload []byte) {
	if msgType == MsgUDPReply {
		uval, ok := rb.udpClients.Load(connID)
		if !ok {
			return
		}
		flow := uval.(*udpFlow)                         //H
		flow.conn.queue.push(payload, flow.destination) //H
		return
	}
	val, ok := rb.conns.Load(connID)
	if !ok {
		if msgType != MsgClose {
			rb.logger.Debug(fmt.Sprintf("relay[joiner]: drop msgType=%d for unknown conn %d (payload=%dB)", msgType, connID, len(payload)))
		}
		return
	}
	tc := val.(*tunnelConn)
	switch msgType {
	case MsgConnectOK:
		select {
		case tc.rdy <- nil:
		default:
		}
	case MsgConnectErr:
		select {
		case tc.rdy <- fmt.Errorf("%s", payload):
		default:
		}
	case MsgData:
		tc.deliver(payload)
	case MsgClose:
		tc.remoteClosed()
		rb.conns.Delete(connID)
	}
}

func (rb *RelayBridge) handleCreatorMessage(connID uint32, msgType byte, payload []byte) {
	switch msgType {
	case MsgConnect:
		handler := rb.accept.TCP
		if handler == nil { // Hiddify: refused, not dialed past the router
			rb.send(connID, MsgConnectErr, []byte("no route"))
			return
		}
		destination := string(payload)
		tc := newTunnelConn(connID, rb)
		rb.conns.Store(connID, tc)
		rb.send(connID, MsgConnectOK, nil)
		go handler(tc, destination)
	case MsgUDP:
		rb.handleUDP(connID, payload) //H: here, in a goroutine each the packets lost their order
	case MsgData:
		val, ok := rb.conns.Load(connID)
		if !ok {
			rb.logger.Debug(fmt.Sprintf("relay[creator]: drop MsgData for unknown conn %d (payload=%dB)", connID, len(payload)))
			rb.send(connID, MsgClose, nil)
			return
		}
		val.(*tunnelConn).deliver(payload)
	case MsgClose:
		found := false
		if val, ok := rb.conns.LoadAndDelete(connID); ok {
			found = true
			val.(*tunnelConn).remoteClosed()
		}
		if uval, ok := rb.udpClients.LoadAndDelete(connID); ok {
			found = true
			uval.(*creatorUDPConn).queue.close() //H
		}
		if !found {
			rb.logger.Debug(fmt.Sprintf("relay[creator]: drop MsgClose for unknown conn %d", connID))
		}
	}
}

func (rb *RelayBridge) handleUDP(connID uint32, payload []byte) {
	if len(payload) < 2 {
		return
	}
	addrLen := int(payload[0])
	if addrLen == 0 || len(payload) < 1+addrLen {
		return
	}
	if bytes.IndexByte(payload[1:1+addrLen], 0) != -1 {
		return
	}
	addr := string(payload[1 : 1+addrLen])
	data := payload[1+addrLen:]
	handler := rb.accept.UDP
	if handler == nil { // Hiddify: dropped, not sent past the router
		return
	}
	var cuc *creatorUDPConn
	if val, ok := rb.udpClients.Load(connID); ok {
		cuc = val.(*creatorUDPConn)
	} else {
		created := &creatorUDPConn{id: connID, rb: rb, queue: newPacketQueue(rb)} //H
		if actual, loaded := rb.udpClients.LoadOrStore(connID, created); loaded {
			cuc = actual.(*creatorUDPConn)
		} else {
			cuc = created
			go handler(cuc, addr)
		}
	}
	cuc.queue.push(data, M.Socksaddr{}) //H
}

type tunnelAddr struct{}

func (tunnelAddr) Network() string { return "call" }
func (tunnelAddr) String() string  { return "call" }

type tunnelConn struct {
	id       uint32
	rb       *RelayBridge
	rdy      chan error
	received *recvqueue.Queue //H
	closed   atomic.Bool
	closeCh  chan struct{}
}

func newTunnelConn(id uint32, rb *RelayBridge) *tunnelConn {
	tc := &tunnelConn{
		id:      id,
		rb:      rb,
		rdy:     make(chan error, 1),
		closeCh: make(chan struct{}),
	}
	tc.received = rb.received.NewQueue(func() { tc.Close() }) //H
	return tc
}

func (tc *tunnelConn) Read(b []byte) (int, error) {
	return tc.received.Read(b) //H
}

func (tc *tunnelConn) Write(b []byte) (int, error) {
	if tc.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	tc.rb.send(tc.id, MsgData, b)
	return len(b), nil
}

func (tc *tunnelConn) Close() error {
	if tc.closed.CompareAndSwap(false, true) {
		close(tc.closeCh)
		tc.rb.send(tc.id, MsgClose, nil)
		tc.rb.conns.Delete(tc.id)
	}
	tc.received.Drop(io.EOF) //H
	return nil
}

func (tc *tunnelConn) LocalAddr() net.Addr                { return tunnelAddr{} }
func (tc *tunnelConn) RemoteAddr() net.Addr               { return tunnelAddr{} }
func (tc *tunnelConn) SetDeadline(t time.Time) error      { return tc.SetReadDeadline(t) }          //H
func (tc *tunnelConn) SetReadDeadline(t time.Time) error  { return tc.received.SetReadDeadline(t) } //H
func (tc *tunnelConn) SetWriteDeadline(t time.Time) error { return nil }

func (tc *tunnelConn) deliver(payload []byte) {
	tc.received.Push(bytes.Clone(payload), tc.rb.holdsBack()) //H
}

func (tc *tunnelConn) remoteClosed() {
	if tc.closed.CompareAndSwap(false, true) {
		close(tc.closeCh)
		tc.received.End(io.EOF) //H
	}
}
