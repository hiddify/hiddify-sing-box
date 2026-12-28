package shadowquic

// The ShadowQUIC server, ported from mihomo's transport/shadowquic (MetaCubeX/mihomo, GPL-3.0) onto
// this package's protocol code and sing's types. //H
//
// JLS does the authentication: jls-quic-go hands the listener only the connections whose client
// proved a user's password, and forwards the others to the JLS upstream, so a prober sees that
// site. A connection that did not authenticate (no upstream to forward to) is closed here.

import (
	"context"
	"encoding/binary"
	"io"
	"maps"
	"net"
	"os"
	"sync"
	"time"

	quic "github.com/metacubex/jls-quic-go"
	tls "github.com/metacubex/jls-tls"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

// commandExtension is mihomo's and the reference server's extension stream. None is offered: the
// reference one gives remote management to any user whose name starts with "admin".
const commandExtension byte = 0xff

const (
	serverPacketInputQueue = 128
	maxUDPPacketSize       = 0xffff
	// maxStreams is the number of streams a peer may have open at once. A proxied connection is a
	// stream, and with the library's default, 100, the 101st waited until another one closed.
	maxStreams = 1 << 60
)

type ServiceHandler interface {
	N.TCPConnectionHandlerEx
	N.UDPConnectionHandlerEx
}

type ServiceOptions struct {
	Context context.Context
	Logger  logger.ContextLogger
	// TLSConfig has the JLS users and server name; QUICConfig the JLS upstream.
	TLSConfig  *tls.Config
	QUICConfig *quic.Config
	// CongestionControl is bbr (default), cubic or new_reno.
	CongestionControl string
	Handler           ServiceHandler
}

type Service struct {
	ctx               context.Context
	logger            logger.ContextLogger
	tlsConfig         *tls.Config
	quicConfig        *quic.Config
	congestionControl string
	handler           ServiceHandler
	listener          *quic.EarlyListener
}

func NewService(options ServiceOptions) (*Service, error) {
	congestionControl := options.CongestionControl
	switch congestionControl {
	case "":
		congestionControl = "bbr"
	case "bbr", "cubic", "new_reno":
	default:
		return nil, E.New("unknown congestion_control: ", options.CongestionControl, ", use bbr, cubic or new_reno")
	}
	if options.TLSConfig == nil || options.TLSConfig.JLSConfig == nil || len(options.TLSConfig.JLSConfig.Users) == 0 {
		return nil, E.New("missing users")
	}
	quicConfig := options.QUICConfig.Clone()
	if quicConfig.MaxIncomingStreams == 0 {
		quicConfig.MaxIncomingStreams = maxStreams
	}
	if quicConfig.MaxIncomingUniStreams == 0 {
		quicConfig.MaxIncomingUniStreams = maxStreams
	}
	return &Service{
		ctx:               options.Context,
		logger:            options.Logger,
		tlsConfig:         options.TLSConfig,
		quicConfig:        quicConfig,
		congestionControl: congestionControl,
		handler:           options.Handler,
	}, nil
}

func (s *Service) Start(conn net.PacketConn) error {
	listener, err := quic.ListenEarly(conn, s.tlsConfig, s.quicConfig)
	if err != nil {
		return err
	}
	s.listener = listener
	go s.loop()
	return nil
}

func (s *Service) Close() error {
	if s.listener == nil {
		return nil
	}
	return s.listener.Close()
}

func (s *Service) loop() {
	for {
		quicConn, err := s.listener.Accept(s.ctx)
		if err != nil {
			if !E.IsClosed(err) && s.ctx.Err() == nil {
				s.logger.Error(E.Cause(err, "accept"))
			}
			return
		}
		jls := quicConn.ConnectionState().TLS.JLS
		if jls.Status != tls.JLSAuthenticated {
			// not a user, and nothing forwarded it: never proxy for a stranger
			_ = quicConn.CloseWithError(0, "")
			continue
		}
		setCongestion(quicConn, s.congestionControl)
		conn := newServerConn(s, quicConn, jls.User)
		go conn.acceptStreams()
	}
}

// serverConn is one client's QUIC connection, with the UDP ids it maps on it. The ids are per
// connection, shared by its associations, as the client keeps them.
type serverConn struct {
	service  *Service
	quicConn *quic.Conn
	ctx      context.Context
	cancel   context.CancelFunc
	source   M.Socksaddr

	access     sync.Mutex
	nextID     uint16
	activeSend map[uint16]struct{}
	recv       map[uint16]*serverRecvSlot
	pending    pendingPackets // datagrams whose id is not named yet
}

type serverRecvSlot struct {
	ready   chan struct{}
	target  *serverAssociation
	address M.Socksaddr
}

func newServerConn(service *Service, quicConn *quic.Conn, user string) *serverConn {
	ctx, cancel := context.WithCancel(auth.ContextWithUser(service.ctx, user))
	conn := &serverConn{
		service:    service,
		quicConn:   quicConn,
		ctx:        ctx,
		cancel:     cancel,
		source:     M.SocksaddrFromNet(quicConn.RemoteAddr()).Unwrap(),
		activeSend: make(map[uint16]struct{}),
		recv:       make(map[uint16]*serverRecvSlot),
	}
	go conn.receiveDatagrams()
	go conn.acceptUniStreams()
	go func() {
		select {
		case <-quicConn.Context().Done():
		case <-service.ctx.Done():
			_ = quicConn.CloseWithError(0, "")
		}
		cancel()
	}()
	return conn
}

func (c *serverConn) acceptStreams() {
	for {
		stream, err := c.quicConn.AcceptStream(c.ctx)
		if err != nil {
			c.cancel()
			return
		}
		go c.handleStream(stream)
	}
}

func (c *serverConn) handleStream(stream *quic.Stream) {
	var command [1]byte
	if _, err := io.ReadFull(stream, command[:]); err != nil {
		closeStream(stream)
		return
	}
	switch command[0] {
	case commandTCPConnect:
		destination, err := addressSerializer.ReadAddrPort(stream)
		if err != nil {
			closeStream(stream)
			return
		}
		conn := &serverStreamConn{Stream: stream, parent: c}
		c.service.handler.NewConnectionEx(c.ctx, conn, c.source, destination, nil)
	case commandUDPAssociationOverDatagram, commandUDPAssociationOverStream:
		if _, err := addressSerializer.ReadAddrPort(stream); err != nil { // 0.0.0.0:0
			closeStream(stream)
			return
		}
		association := newServerAssociation(c, stream, command[0] == commandUDPAssociationOverStream)
		go association.serve()
	default: // bind, SunnyQUIC authentication, extensions
		closeStream(stream)
	}
}

func closeStream(stream *quic.Stream) {
	stream.CancelRead(0)
	_ = stream.Close()
}

func (c *serverConn) receiveDatagrams() {
	for {
		message, err := c.quicConn.ReceiveDatagram(c.ctx)
		if err != nil {
			c.cancel()
			return
		}
		if len(message) < 2 {
			continue
		}
		c.feed(binary.BigEndian.Uint16(message), message[2:])
	}
}

func (c *serverConn) acceptUniStreams() {
	for {
		stream, err := c.quicConn.AcceptUniStream(c.ctx)
		if err != nil {
			c.cancel()
			return
		}
		go c.handleUniStream(stream)
	}
}

// handleUniStream reads a UDP-over-stream sender: its id, then packets with a 16-bit length.
func (c *serverConn) handleUniStream(stream *quic.ReceiveStream) {
	defer stream.CancelRead(0)
	var id uint16
	if err := binary.Read(stream, binary.BigEndian, &id); err != nil {
		return
	}
	association, address, err := c.waitTarget(id)
	if err != nil {
		return
	}
	for {
		var length uint16
		if err = binary.Read(stream, binary.BigEndian, &length); err != nil {
			return
		}
		payload := make([]byte, int(length))
		if _, err = io.ReadFull(stream, payload); err != nil {
			return
		}
		association.deliver(payload, address)
	}
}

// feed hands a datagram to the association its id belongs to, or keeps a few until the control
// stream names the id: a datagram can overtake it.
func (c *serverConn) feed(id uint16, payload []byte) {
	c.access.Lock()
	slot := c.recv[id]
	if slot != nil && slot.target != nil {
		association, address := slot.target, slot.address
		c.access.Unlock()
		association.deliver(payload, address)
		return
	}
	c.pending.hold(id, payload)
	c.access.Unlock()
}

// waitTarget waits until the control stream names id. A stream of a session that closed is never
// named, so the wait ends.
func (c *serverConn) waitTarget(id uint16) (*serverAssociation, M.Socksaddr, error) {
	timer := time.NewTimer(unknownIDTimeout)
	defer timer.Stop()
	for {
		c.access.Lock()
		slot := c.recv[id]
		if slot == nil {
			slot = &serverRecvSlot{ready: make(chan struct{})}
			c.recv[id] = slot
		}
		if slot.target != nil {
			association, address := slot.target, slot.address
			c.access.Unlock()
			return association, address, nil
		}
		c.access.Unlock()
		select {
		case <-slot.ready:
		case <-timer.C:
			c.access.Lock()
			if c.recv[id] == slot && slot.target == nil {
				delete(c.recv, id)
			}
			c.access.Unlock()
			return nil, M.Socksaddr{}, os.ErrDeadlineExceeded
		case <-c.ctx.Done():
			return nil, M.Socksaddr{}, net.ErrClosed
		}
	}
}

func (c *serverConn) storeTarget(id uint16, association *serverAssociation, address M.Socksaddr) {
	c.access.Lock()
	slot := c.recv[id]
	if slot == nil {
		slot = &serverRecvSlot{ready: make(chan struct{})}
		c.recv[id] = slot
	}
	waiting := slot.target == nil
	slot.target, slot.address = association, address
	pending := c.pending.take(id)
	if waiting {
		close(slot.ready)
	}
	c.access.Unlock()
	for _, payload := range pending {
		association.deliver(payload, address)
	}
}

func (c *serverConn) removeTargets(association *serverAssociation, ids map[uint16]struct{}) {
	c.access.Lock()
	defer c.access.Unlock()
	for id := range ids {
		if slot := c.recv[id]; slot != nil && slot.target == association {
			delete(c.recv, id)
		}
	}
}

func (c *serverConn) allocateSendID() (uint16, error) {
	c.access.Lock()
	defer c.access.Unlock()
	start := c.nextID
	for {
		id := c.nextID
		c.nextID++
		if _, exists := c.activeSend[id]; !exists {
			c.activeSend[id] = struct{}{}
			return id, nil
		}
		if c.nextID == start {
			return 0, E.New("shadowquic: too many udp contexts")
		}
	}
}

func (c *serverConn) releaseSendIDs(ids map[uint16]struct{}) {
	c.access.Lock()
	defer c.access.Unlock()
	for id := range ids {
		delete(c.activeSend, id)
	}
}

type serverStreamConn struct {
	*quic.Stream
	parent *serverConn
}

func (c *serverStreamConn) Read(b []byte) (int, error) {
	n, err := c.Stream.Read(b)
	return n, wrapQUICError(err)
}

func (c *serverStreamConn) Write(b []byte) (int, error) {
	n, err := c.Stream.Write(b)
	return n, wrapQUICError(err)
}

func (c *serverStreamConn) Close() error {
	c.Stream.CancelRead(0)
	return c.Stream.Close()
}

func (c *serverStreamConn) LocalAddr() net.Addr  { return c.parent.quicConn.LocalAddr() }
func (c *serverStreamConn) RemoteAddr() net.Addr { return c.parent.quicConn.RemoteAddr() }

type serverPacket struct {
	data    []byte
	address M.Socksaddr
}

// serverAssociation is one UDP association: a control stream on which each side names the
// destinations of its ids, and the packets in datagrams or in one-way streams.
type serverAssociation struct {
	parent     *serverConn
	overStream bool
	control    *quic.Stream
	input      chan serverPacket

	writeAccess sync.Mutex // held for one WritePacket, which may wait for the peer

	access     sync.Mutex // guards the maps, never held while waiting
	sendIDs    map[M.Socksaddr]uint16
	sendIDSet  map[uint16]struct{}
	recvIDSet  map[uint16]struct{}
	uniStreams map[M.Socksaddr]*quic.SendStream

	ctx       context.Context // ends with closed
	cancel    context.CancelFunc
	closed    chan struct{}
	closeOnce sync.Once

	readDeadline pipe.Deadline
}

func newServerAssociation(parent *serverConn, control *quic.Stream, overStream bool) *serverAssociation {
	ctx, cancel := context.WithCancel(parent.ctx)
	association := &serverAssociation{
		ctx:          ctx,
		cancel:       cancel,
		parent:       parent,
		overStream:   overStream,
		control:      control,
		input:        make(chan serverPacket, serverPacketInputQueue),
		sendIDs:      make(map[M.Socksaddr]uint16),
		sendIDSet:    make(map[uint16]struct{}),
		recvIDSet:    make(map[uint16]struct{}),
		uniStreams:   make(map[M.Socksaddr]*quic.SendStream),
		closed:       make(chan struct{}),
		readDeadline: pipe.MakeDeadline(),
	}
	go association.readControl()
	go func() {
		select {
		case <-parent.ctx.Done():
			_ = association.Close()
		case <-association.closed:
		}
	}()
	return association
}

// serve waits for the first packet, so the router gets its destination, and hands the
// association over.
func (a *serverAssociation) serve() {
	select {
	case first := <-a.input:
		buffer := buf.As(first.data)
		conn := bufio.NewCachedPacketConn(a, buffer, first.address)
		a.parent.service.handler.NewPacketConnectionEx(a.parent.ctx, conn, a.parent.source, first.address, nil)
	case <-a.closed:
	}
}

func (a *serverAssociation) readControl() {
	defer a.Close()
	for {
		address, err := addressSerializer.ReadAddrPort(a.control)
		if err != nil {
			return
		}
		var id uint16
		if err = binary.Read(a.control, binary.BigEndian, &id); err != nil {
			return
		}
		a.access.Lock()
		a.recvIDSet[id] = struct{}{}
		a.access.Unlock()
		a.parent.storeTarget(id, a, address)
	}
}

func (a *serverAssociation) deliver(payload []byte, address M.Socksaddr) {
	select {
	case a.input <- serverPacket{data: payload, address: address}:
	case <-a.closed:
	default: // full: dropped, as UDP
	}
}

func (a *serverAssociation) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	select {
	case packet := <-a.input:
		_, err := buffer.Write(packet.data)
		return packet.address, err
	case <-a.closed:
		return M.Socksaddr{}, net.ErrClosed
	case <-a.readDeadline.Wait():
		return M.Socksaddr{}, os.ErrDeadlineExceeded
	}
}

func (a *serverAssociation) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	if buffer.Len() > maxUDPPacketSize {
		return E.New("shadowquic: packet too large")
	}
	select {
	case <-a.closed:
		return net.ErrClosed
	default:
	}
	destination = destination.Unwrap()
	a.writeAccess.Lock()
	defer a.writeAccess.Unlock()
	id, err := a.sendID(destination)
	if err != nil {
		return err
	}
	if !a.overStream {
		packet := make([]byte, 2+buffer.Len())
		binary.BigEndian.PutUint16(packet, id)
		copy(packet[2:], buffer.Bytes())
		return wrapQUICError(packetTooBig(a.parent.quicConn.SendDatagram(packet)))
	}
	stream, err := a.uniStream(destination, id)
	if err != nil {
		return err
	}
	packet := make([]byte, 2+buffer.Len())
	binary.BigEndian.PutUint16(packet, uint16(buffer.Len()))
	copy(packet[2:], buffer.Bytes())
	_, err = stream.Write(packet)
	return wrapQUICError(err)
}

// sendID returns the id of the packets from destination, and names a new one to the client.
// The caller holds writeAccess.
func (a *serverAssociation) sendID(destination M.Socksaddr) (uint16, error) {
	a.access.Lock()
	if a.sendIDSet == nil { // closed
		a.access.Unlock()
		return 0, net.ErrClosed
	}
	id, exists := a.sendIDs[destination]
	if exists {
		a.access.Unlock()
		return id, nil
	}
	id, err := a.parent.allocateSendID()
	if err == nil {
		a.sendIDSet[id] = struct{}{}
	}
	a.access.Unlock()
	if err != nil {
		return 0, err
	}
	control := buf.NewSize(addressSerializer.AddrPortLen(destination) + 2)
	defer control.Release()
	err = addressSerializer.WriteAddrPort(control, destination)
	if err == nil {
		err = binary.Write(control, binary.BigEndian, id)
	}
	if err == nil {
		_, err = a.control.Write(control.Bytes())
	}
	a.access.Lock()
	defer a.access.Unlock()
	if err != nil {
		if _, held := a.sendIDSet[id]; held { // else Close released it
			delete(a.sendIDSet, id)
			a.parent.releaseSendIDs(map[uint16]struct{}{id: {}})
		}
		return 0, wrapQUICError(err)
	}
	a.sendIDs[destination] = id
	return id, nil
}

// uniStream returns the stream of the packets from destination. The caller holds writeAccess.
func (a *serverAssociation) uniStream(destination M.Socksaddr, id uint16) (*quic.SendStream, error) {
	a.access.Lock()
	stream := a.uniStreams[destination]
	a.access.Unlock()
	if stream != nil {
		return stream, nil
	}
	stream, err := a.parent.quicConn.OpenUniStreamSync(a.ctx) // waits while the client has too many
	if err != nil {
		return nil, wrapQUICError(err)
	}
	a.access.Lock()
	closed := a.uniStreams == nil
	if !closed {
		a.uniStreams[destination] = stream
	}
	a.access.Unlock()
	if closed {
		_ = stream.Close()
		return nil, net.ErrClosed
	}
	if err = binary.Write(stream, binary.BigEndian, id); err != nil {
		return nil, wrapQUICError(err)
	}
	return stream, nil
}

func (a *serverAssociation) Close() error {
	a.closeOnce.Do(func() {
		close(a.closed)
		a.cancel()
		a.control.CancelRead(0)
		_ = a.control.SetWriteDeadline(time.Now())
		a.access.Lock()
		sendIDs, recvIDs, streams := a.sendIDSet, maps.Clone(a.recvIDSet), a.uniStreams
		a.sendIDSet, a.uniStreams = nil, nil
		a.access.Unlock()
		for _, stream := range streams {
			_ = stream.SetWriteDeadline(time.Now()) // a write may wait on it
			_ = stream.Close()
		}
		a.parent.releaseSendIDs(sendIDs)
		a.parent.removeTargets(a, recvIDs)
		_ = a.control.Close()
	})
	return nil
}

func (a *serverAssociation) LocalAddr() net.Addr  { return a.parent.quicConn.LocalAddr() }
func (a *serverAssociation) RemoteAddr() net.Addr { return a.parent.quicConn.RemoteAddr() }

func (a *serverAssociation) SetReadDeadline(t time.Time) error {
	a.readDeadline.Set(t)
	return nil
}

func (a *serverAssociation) SetWriteDeadline(time.Time) error { return os.ErrInvalid }

func (a *serverAssociation) SetDeadline(t time.Time) error { return a.SetReadDeadline(t) }

var _ N.PacketConn = (*serverAssociation)(nil)
