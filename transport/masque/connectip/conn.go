package connectip

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/quic-go/quicvarint"
)

type CloseError struct {
	Remote bool
	err    error
}

func (e *CloseError) Error() string {
	if e.err == nil {
		return net.ErrClosed.Error()
	}
	return e.err.Error()
}

func (e *CloseError) Is(target error) bool { return target == net.ErrClosed }

// Unwrap returns the error that ended the stream, or nil after a FIN, Close, or H3_NO_ERROR.
func (e *CloseError) Unwrap() error { return e.err }

// closeCause returns nil if the stream or the connection was closed with H3_NO_ERROR.
func closeCause(err error) error {
	h3Err, ok := errors.AsType[*http3.Error](err)
	if ok && h3Err.ErrorCode == http3.ErrCodeNoError {
		return nil
	}
	return err
}

type http3Stream interface {
	io.ReadWriteCloser
	ReceiveDatagram(context.Context) ([]byte, error)
	SendDatagram([]byte) error
	CancelRead(quic.StreamErrorCode)
	CancelWrite(quic.StreamErrorCode)
	SetWriteDeadline(time.Time) error
}

var (
	_ http3Stream = &http3.Stream{}
	_ http3Stream = &http3.RequestStream{}
)

// If a packet is too large to fit into a QUIC datagram,
// we send an ICMP Packet Too Big packet.
// On IPv6, the minimum MTU of a link is 1280 bytes.
const minMTU = 1280

// Bound pending capsules in both directions. Queues only grow when the peer
// falls behind reading the stream or the application falls behind receiving updates.
const maxQueuedCapsules = 128

type streamWrite struct {
	Data []byte
	Fin  bool
}

// Conn is a connection that proxies IP packets over HTTP/3.
type Conn struct {
	str       http3Stream
	closeConn func() error
	// datagramOnly is set for transports that can't carry control capsules (HTTP/2).
	datagramOnly bool
	// allowAny disables the source / destination checks on incoming and outgoing packets.
	allowAny    atomic.Bool
	writeNotify chan struct{}
	writeDone   chan error

	assignedAddressUpdates chan []AssignedAddress
	addressRequests        chan *addressRequestCapsule
	availableRouteUpdates  chan []IPRoute

	mu                   sync.Mutex
	queuedWrites         []streamWrite
	peerAddresses        []netip.Prefix // IP prefixes that we assigned to the peer
	localRoutes          []IPRoute      // IP routes that we advertised to the peer
	assignedAddresses    []netip.Prefix // IP prefixes that the peer assigned to us
	peerRoutes           []IPRoute      // IP routes that the peer advertised to us
	lastAddressRequestID AddressRequestID

	ctx       context.Context // canceled when the connection is closed, with a *CloseError as the cause
	ctxCancel context.CancelCauseFunc
}

func newProxiedConn(str http3Stream, closeConn func() error) *Conn {
	return newConn(str, closeConn, false)
}

// newDatagramOnlyConn creates a Conn for a transport that only carries
// DATAGRAMs, and neither sends nor receives control capsules.
func newDatagramOnlyConn(str http3Stream, closeConn func() error) *Conn {
	return newConn(str, closeConn, true)
}

func newConn(str http3Stream, closeConn func() error, datagramOnly bool) *Conn {
	ctx, ctxCancel := context.WithCancelCause(context.Background())
	c := &Conn{
		str:                    str,
		closeConn:              closeConn,
		writeNotify:            make(chan struct{}, 1),
		writeDone:              make(chan error, 1),
		assignedAddressUpdates: make(chan []AssignedAddress, maxQueuedCapsules),
		addressRequests:        make(chan *addressRequestCapsule, maxQueuedCapsules),
		availableRouteUpdates:  make(chan []IPRoute, 1),
		ctx:                    ctx,
		ctxCancel:              ctxCancel,
		datagramOnly:           datagramOnly,
	}
	if datagramOnly {
		close(c.writeDone)
		return c
	}
	go func() {
		err := c.readFromStream()
		c.mu.Lock()
		if c.ctx.Err() == nil {
			c.ctxCancel(&CloseError{Remote: true, err: closeCause(err)})
			if err != nil {
				// Abort without consuming the remaining capsule payload.
				c.str.CancelRead(quic.StreamErrorCode(http3.ErrCodeExcessiveLoad))
				c.str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeExcessiveLoad))
				close(c.writeNotify)
			} else {
				_ = c.queueWrite(streamWrite{Fin: true})
			}
		}
		c.mu.Unlock()
		// Capsules are only created while the connection is open, and parsed by this goroutine.
		// Since the connection is closed now, no more capsules can be logged.
	}()
	go func() {
		err := c.writeToStream()
		if err != nil {
			c.mu.Lock()
			if c.ctx.Err() == nil {
				c.ctxCancel(&CloseError{Remote: true, err: closeCause(err)})
				c.str.CancelRead(quic.StreamErrorCode(http3.ErrCodeExcessiveLoad))
				c.str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeExcessiveLoad))
			} else {
				// A write can time out while graceful shutdown is pending.
				c.str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeNoError))
			}
			c.mu.Unlock()
		}
		c.writeDone <- err
		close(c.writeDone)
	}()
	return c
}

// AdvertiseRoute schedules an advertisement of the available routes to the peer.
// It returns once the advertisement has been queued.
func (c *Conn) AdvertiseRoute(routes []IPRoute) error {
	if err := validateRouteAdvertisement(routes); err != nil {
		return err
	}

	c.mu.Lock()
	if err := context.Cause(c.ctx); err != nil {
		c.mu.Unlock()
		return err
	}
	routes = slices.Clone(routes)
	err := c.queueCapsule(&routeAdvertisementCapsule{IPAddressRanges: routes})
	if err == nil {
		c.localRoutes = routes
	}
	c.mu.Unlock()
	if err != nil {
		_ = c.Close()
		return err
	}
	return nil
}

// RequestAddresses requests address prefixes from the peer and returns once the
// request is queued. It allocates a unique, nonzero ID for each prefix in input order.
// The IDs have no semantic meaning and can be used to correlate assignments
// returned by [Conn.ReceiveAddressAssignment] with the requested prefixes.
//
// Prefixes must be valid, with all bits outside the prefix set to zero.
// An unspecified address (0.0.0.0 or ::) requests any address of that family,
// with the prefix length indicating the preferred size.
func (c *Conn) RequestAddresses(prefixes []netip.Prefix) ([]AddressRequestID, error) {
	if len(prefixes) == 0 {
		return nil, errors.New("connect-ip: address request must contain at least one prefix")
	}
	for i, p := range prefixes {
		if !p.IsValid() || p != p.Masked() {
			return nil, fmt.Errorf("connect-ip: invalid requested prefix %d: %s", i, p)
		}
	}

	c.mu.Lock()
	if err := context.Cause(c.ctx); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	ids := make([]AddressRequestID, len(prefixes))
	for i := range ids {
		ids[i] = c.lastAddressRequestID + AddressRequestID(i) + 1
	}
	capsule := &addressRequestCapsule{RequestIDs: ids, Prefixes: prefixes}
	err := c.queueCapsule(capsule)
	if err == nil {
		c.lastAddressRequestID = ids[len(ids)-1]
	}
	c.mu.Unlock()
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return ids, nil
}

// ReceiveAddressAssignment waits for the next complete address assignment,
// Each assignment replaces the preceding one; request IDs only provide optional correlation.
// Call this method in a loop from one goroutine.
func (c *Conn) ReceiveAddressAssignment(ctx context.Context) ([]AssignedAddress, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case assignment := <-c.assignedAddressUpdates:
		return assignment, nil
	case <-c.ctx.Done():
		// Deliver queued responses before reporting closure.
		select {
		case assignment := <-c.assignedAddressUpdates:
			return assignment, nil
		default:
			return nil, context.Cause(c.ctx)
		}
	}
}

// ReceiveAddressRequest waits for the next address request from the peer.
// This method should be called in a loop, and each request should be answered with [AddressRequest.Respond].
func (c *Conn) ReceiveAddressRequest(ctx context.Context) (*AddressRequest, error) {
	var requested *addressRequestCapsule
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case requested = <-c.addressRequests:
	case <-c.ctx.Done():
		select {
		case requested = <-c.addressRequests:
		default:
			return nil, context.Cause(c.ctx)
		}
	}
	return newAddressRequest(c, requested), nil
}

// AssignAddresses schedules an assignment of address prefixes to the peer.
// A nil or empty slice removes all assigned addresses.
func (c *Conn) AssignAddresses(prefixes []netip.Prefix) error {
	capsule := &addressAssignCapsule{
		AssignedAddresses: make([]AssignedAddress, len(prefixes)),
	}
	for i, p := range prefixes {
		capsule.AssignedAddresses[i] = AssignedAddress{IPPrefix: p}
	}
	return c.sendAddressAssignment(capsule)
}

func (c *Conn) sendAddressAssignment(capsule *addressAssignCapsule) error {
	for i, addr := range capsule.AssignedAddresses {
		p := addr.IPPrefix
		if !p.IsValid() || p != p.Masked() {
			return fmt.Errorf("connect-ip: invalid assigned prefix %d: %s", i, p)
		}
	}

	c.mu.Lock()
	if err := context.Cause(c.ctx); err != nil {
		c.mu.Unlock()
		return err
	}
	if err := c.queueCapsule(capsule); err != nil {
		c.mu.Unlock()
		_ = c.Close()
		return err
	}

	// Keep an empty assignment distinct from not having sent one.
	prefixes := make([]netip.Prefix, 0, len(capsule.AssignedAddresses))
	for _, assigned := range capsule.AssignedAddresses {
		if !assigned.Rejected() {
			prefixes = append(prefixes, assigned.IPPrefix)
		}
	}
	c.peerAddresses = prefixes
	c.mu.Unlock()
	return nil
}

// queueCapsule serializes and queues a capsule.
func (c *Conn) queueCapsule(capsule capsule) error {
	return c.queueWrite(streamWrite{Data: capsule.append(nil)})
}

func (c *Conn) queueWrite(w streamWrite) error {
	if w.Fin {
		// Interrupt pending capsule writes so shutdown cannot stall.
		_ = c.str.SetWriteDeadline(time.Now())
	} else if len(c.queuedWrites) >= maxQueuedCapsules {
		err := errors.New("connect-ip: capsule queue full")
		c.ctxCancel(&CloseError{Remote: false, err: err})
		c.str.CancelRead(quic.StreamErrorCode(http3.ErrCodeExcessiveLoad))
		c.str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeExcessiveLoad))
		close(c.writeNotify)
		return err
	}

	c.queuedWrites = append(c.queuedWrites, w)

	select {
	case c.writeNotify <- struct{}{}:
	default:
	}
	return nil
}

func queueLatest[T any](ch chan T, value T) {
	for {
		select {
		case ch <- value:
			return
		case <-ch:
		}
	}
}

// Routes returns the routes that the peer currently advertised.
// Note that at any point during the connection, the peer can change the advertised routes.
// It is therefore recommended to call this function in a loop.
func (c *Conn) Routes(ctx context.Context) ([]IPRoute, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.ctx.Done():
		return nil, context.Cause(c.ctx)
	case routes := <-c.availableRouteUpdates:
		return routes, nil
	}
}

func (c *Conn) readFromStream() error {
	p := http3.NewCapsuleParser(quicvarint.NewReader(c.str))
	for {
		t, cr, err := p.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		capsule, err := parseCapsule(t, cr)
		if err != nil {
			return err
		}
		switch capsule := capsule.(type) {
		case *addressAssignCapsule:
			prefixes := make([]netip.Prefix, 0, len(capsule.AssignedAddresses))
			for _, assigned := range capsule.AssignedAddresses {
				if !assigned.Rejected() {
					prefixes = append(prefixes, assigned.IPPrefix)
				}
			}
			c.mu.Lock()
			c.assignedAddresses = prefixes
			c.mu.Unlock()
			select {
			case c.assignedAddressUpdates <- capsule.AssignedAddresses:
			default:
				return errors.New("connect-ip: address assignment queue full")
			}
		case *addressRequestCapsule:
			select {
			case c.addressRequests <- capsule:
			default:
				return errors.New("connect-ip: address request queue full")
			}
		case *routeAdvertisementCapsule:
			// Store the routes first, so that WritePacket can send to them once Routes returns them.
			c.mu.Lock()
			c.peerRoutes = slices.Clone(capsule.IPAddressRanges)
			c.mu.Unlock()
			queueLatest(c.availableRouteUpdates, capsule.IPAddressRanges)
		}
	}
}

func (c *Conn) writeToStream() error {
	for range c.writeNotify {
		for {
			c.mu.Lock()
			if len(c.queuedWrites) == 0 {
				c.mu.Unlock()
				break
			}
			w := c.queuedWrites[0]
			c.queuedWrites[0] = streamWrite{}
			c.queuedWrites = c.queuedWrites[1:]
			c.mu.Unlock()

			if w.Fin {
				return c.str.Close()
			}
			if _, err := c.str.Write(w.Data); err != nil {
				return err
			}
		}
	}
	return context.Cause(c.ctx)
}

func (c *Conn) ReadPacket(b []byte) (n int, err error) {
	packet, err := c.ReadPacketZeroCopy()
	if err != nil {
		return 0, err
	}
	return copy(b, packet), nil
}

// SetAllowAnyRoute disables the source and destination address checks
// for packets sent and received on this connection.
// This is needed for peers that don't advertise routes or assign addresses
// the way RFC 9484 expects.
func (c *Conn) SetAllowAnyRoute(allow bool) { c.allowAny.Store(allow) }

// ReadPacketZeroCopy reads and validates an IP packet, returning a slice backed
// by the transport's receive buffer. The caller must finish using the returned
// packet before calling ReadPacketZeroCopy again.
func (c *Conn) ReadPacketZeroCopy() ([]byte, error) {
start:
	data, err := c.str.ReceiveDatagram(c.ctx)
	if err != nil {
		return nil, err
	}
	contextID, n, err := quicvarint.Parse(data)
	if err != nil {
		// TODO: close connection
		return nil, fmt.Errorf("connect-ip: malformed datagram: %w", err)
	}
	if contextID != 0 {
		// Drop this datagram. We currently only support proxying of IP payloads.
		goto start
	}
	if err := c.handleIncomingProxiedPacket(data[n:]); err != nil {
		log.Printf("dropping proxied packet: %s", err)
		goto start
	}
	return data[n:], nil
}

func (c *Conn) handleIncomingProxiedPacket(data []byte) error {
	src, dst, ipProto, err := parseIPHeader(data)
	if err != nil {
		return err
	}

	c.mu.Lock()
	assignedAddresses := c.assignedAddresses
	localRoutes := c.localRoutes
	peerAddresses := c.peerAddresses
	peerRoutes := c.peerRoutes
	c.mu.Unlock()

	// We don't necessarily assign any addresses to the peer.
	// For example, in the Remote Access VPN use case (RFC 9484, section 8.1),
	// the client accepts incoming traffic from all IPs.
	if !isAllowedSource(src, peerAddresses, nil) {
		// ICMP errors can originate from any router on the path (see Section 7.2.1 of RFC 9484).
		// We accept them if we could have sent the packet that caused the error.
		invoking, ok := icmpInvokingPacket(data, ipProto)
		if !ok {
			// TODO: send ICMP
			return fmt.Errorf("connect-ip: datagram source address not allowed: %s", src)
		}
		invokingSrc, invokingDst, invokingProto, err := parseTruncatedIPHeader(invoking)
		if err != nil {
			return errors.New("connect-ip: malformed ICMP error message")
		}
		// ICMP errors are always sent to the source address of the packet that caused the error.
		if invokingSrc != dst {
			return fmt.Errorf("connect-ip: ICMP error sent to %s for a packet from %s", dst, invokingSrc)
		}
		if !isAllowedSource(invokingSrc, assignedAddresses, localRoutes) ||
			!isAllowedDestination(invokingDst, invokingProto, peerAddresses, peerRoutes) {
			return fmt.Errorf(
				"connect-ip: ICMP error for a packet that couldn't have been sent through the tunnel: %s -> %s (protocol: %d)",
				invokingSrc, invokingDst, invokingProto,
			)
		}
	}

	// The destination IP address is valid if it
	// 1. is within one of the ranges assigned to us, or
	// 2. is within one of the ranges that we advertised to the peer.
	if !isAllowedDestination(dst, ipProto, assignedAddresses, localRoutes) && !c.allowAny.Load() {
		// TODO: send ICMP
		return fmt.Errorf("connect-ip: datagram destination address / protocol not allowed: %s (protocol: %d)", dst, ipProto)
	}
	return nil
}

// WritePacket writes an IP packet to the stream.
// The packet is dropped unless its destination was assigned to the peer or matches one of the peer's routes.
// If the peer assigned addresses to us, the source address needs to be one of these addresses,
// or be covered by one of the routes that we advertised.
// If sending the packet fails, it might return an ICMP packet.
// It is the caller's responsibility to send the ICMP packet to the sender.
func (c *Conn) WritePacket(b []byte) (icmp []byte, err error) {
	// The stream's send side is closed asynchronously,
	// so it might still accept datagrams after the connection was closed.
	select {
	case <-c.ctx.Done():
		return nil, context.Cause(c.ctx)
	default:
	}

	data, err := c.composeDatagram(b)
	if err != nil {
		log.Printf("dropping proxied packet (%d bytes) that can't be proxied: %s", len(b), err)
		return nil, nil
	}
	return c.sendComposedDatagram(data, b)
}

// WritePacketBuffer writes an IP packet from buf[packetOffset:packetOffset+packetLen].
// If packetOffset leaves enough room for the DATAGRAM context ID, the packet is
// sent in place without allocating or copying the packet payload.
func (c *Conn) WritePacketBuffer(buf []byte, packetOffset, packetLen int) (icmp []byte, err error) {
	if packetOffset < 0 || packetLen < 0 || packetOffset+packetLen > len(buf) {
		return nil, errors.New("connect-ip: invalid packet bounds")
	}
	if packetOffset < len(contextIDZero) {
		return c.WritePacket(buf[packetOffset : packetOffset+packetLen])
	}
	select {
	case <-c.ctx.Done():
		return nil, context.Cause(c.ctx)
	default:
	}

	packet := buf[packetOffset : packetOffset+packetLen]
	if err := c.validateOutgoingPacket(packet); err != nil {
		log.Printf("dropping proxied packet (%d bytes) that can't be proxied: %s", len(packet), err)
		return nil, nil
	}
	copy(buf[packetOffset-len(contextIDZero):packetOffset], contextIDZero)
	data := buf[packetOffset-len(contextIDZero) : packetOffset+packetLen]
	return c.sendComposedDatagram(data, packet)
}

func (c *Conn) sendComposedDatagram(data, b []byte) (icmp []byte, err error) {
	if err := c.str.SendDatagram(data); err != nil {
		if _, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok {
			resp := newICMPTooLargePacket(b, minMTU)
			icmpPacket, err := resp.Marshal()
			if err != nil {
				log.Printf("failed to compose ICMP too large packet: %s", err)
				return nil, nil
			}
			return icmpPacket, nil
		}
		select {
		case <-c.ctx.Done():
			return nil, context.Cause(c.ctx)
		default:
			return nil, err
		}
	}
	return nil, nil
}

func (c *Conn) composeDatagram(b []byte) ([]byte, error) {
	if err := c.validateOutgoingPacket(b); err != nil {
		return nil, err
	}
	data := make([]byte, 0, len(contextIDZero)+len(b))
	data = append(data, contextIDZero...)
	data = append(data, b...)
	return data, nil
}

// validateOutgoingPacket checks the packet against the negotiated addresses and routes,
// and decrements its TTL / Hop Limit (updating the IPv4 checksum) in place.
func (c *Conn) validateOutgoingPacket(b []byte) error {
	src, dst, ipProto, err := parseIPHeader(b)
	if err != nil {
		return err
	}

	c.mu.Lock()
	assignedAddresses := c.assignedAddresses
	localRoutes := c.localRoutes
	peerAddresses := c.peerAddresses
	peerRoutes := c.peerRoutes
	c.mu.Unlock()
	allowAny := c.allowAny.Load()

	// The source IP address is valid if
	// 1. the peer didn't assign any addresses to us, or
	// 2. it is within one of the ranges assigned to us, or
	// 3. it is within one of the ranges that we advertised to the peer (independent of the IP protocol),
	//    since we're forwarding packets from these networks.
	//
	// ICMP errors can originate from any router on the path, so we don't check their source address.
	// Instead, we check that we would have accepted the packet that caused the error from the peer.
	// This prevents proxies from forwarding ICMP errors to the wrong client
	// when clients share an address (see Section 11 of RFC 9484).
	if invoking, ok := icmpInvokingPacket(b, ipProto); ok {
		invokingSrc, invokingDst, invokingProto, err := parseTruncatedIPHeader(invoking)
		if err != nil {
			return errors.New("connect-ip: malformed ICMP error message")
		}
		// ICMP errors are always sent to the source address of the packet that caused the error.
		if invokingSrc != dst {
			return fmt.Errorf("connect-ip: ICMP error sent to %s for a packet from %s", dst, invokingSrc)
		}
		if !isAllowedSource(invokingSrc, peerAddresses, nil) ||
			!isAllowedDestination(invokingDst, invokingProto, assignedAddresses, localRoutes) {
			return fmt.Errorf(
				"connect-ip: ICMP error for a packet that couldn't have been received through the tunnel: %s -> %s (protocol: %d)",
				invokingSrc, invokingDst, invokingProto,
			)
		}
	} else if !isAllowedSource(src, assignedAddresses, localRoutes) && !allowAny {
		return fmt.Errorf("connect-ip: source address not allowed: %s", src)
	}
	// The destination IP address is valid if it
	// 1. is within one of the ranges that we assigned to the peer, or
	// 2. is within one of the ranges that the peer advertised to us.
	if !isAllowedDestination(dst, ipProto, peerAddresses, peerRoutes) && !allowAny {
		return fmt.Errorf("connect-ip: destination address / protocol not allowed: %s (protocol: %d)", dst, ipProto)
	}

	switch ipVersion(b) {
	case 4:
		ttl := b[8]
		if ttl <= 1 {
			return fmt.Errorf("connect-ip: datagram TTL too small: %d", ttl)
		}
		b[8]-- // decrement TTL
		// recalculate the checksum
		hdrLen := int(b[0]&0x0f) * 4
		binary.BigEndian.PutUint16(b[10:12], calculateIPv4Checksum(b[:hdrLen]))
	case 6:
		hopLimit := b[7]
		if hopLimit <= 1 {
			return fmt.Errorf("connect-ip: datagram Hop Limit too small: %d", hopLimit)
		}
		b[7]-- // Decrement Hop Limit
	}
	return nil
}

func (c *Conn) Close() error {
	c.mu.Lock()
	if c.ctx.Err() == nil {
		c.ctxCancel(&CloseError{Remote: false})
		if c.datagramOnly {
			_ = c.str.Close()
		} else {
			_ = c.queueWrite(streamWrite{Fin: true})
		}
	}
	closeConn := c.closeConn
	c.closeConn = nil
	c.mu.Unlock()
	err := <-c.writeDone
	c.str.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
	if closeConn != nil {
		return errors.Join(err, closeConn())
	}
	return err
}
