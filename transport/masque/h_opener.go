package masque

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"hash/crc32"
	"net"
	"strings"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// The opener is what an HTTP/3 connection sends before its QUIC Initial, as Aether's (925c4a3):
// some filters (Iran's) cut an unknown UDP flow after 13 to 19 packets, so the handshake gets
// through and then the tunnel carries nothing, but let a flow that starts as STUN through whole.
// "stun" sends two STUN binding requests shaped as ICE connectivity checks (WebRTC's), with a
// valid FINGERPRINT; "quic-v2" sends a QUIC version 2 long-header packet, which the server
// answers with a version negotiation, and waits up to the opener wait for that answer; "auto"
// sends both. Cloudflare's MASQUE port does not answer STUN, which is harmless. After a pause of
// the refresh time in what the connection sends, the opener is sent again before the next
// packet, as the filter forgets an idle flow.

// Opener settings.
const (
	OpenerOff    = "off"
	OpenerSTUN   = "stun"
	OpenerQUICv2 = "quic-v2"
	OpenerAuto   = "auto"
)

const (
	// DefaultOpenerWait is the wait for an answer to the QUIC v2 packet, as Aether's.
	DefaultOpenerWait = 600 * time.Millisecond
	// DefaultOpenerRefresh is the pause after which the opener is sent again, as Aether's
	// FORGOTTEN_AFTER: the filter forgets an idle flow after about 30 seconds.
	DefaultOpenerRefresh = 15 * time.Second
)

// Opener is what goes before the QUIC Initial of an HTTP/3 connection; the zero value sends
// nothing.
type Opener struct {
	STUN   bool
	QUICv2 bool
	// Wait is the most the connect waits for an answer to the QUIC v2 packet; none when negative.
	Wait time.Duration
	// Refresh sends the opener again before a packet that follows this long without one sent;
	// never when negative.
	Refresh time.Duration
}

// ParseOpener reads the opener setting ("", "off", "stun", "quic-v2" or "auto"); a zero wait or
// refresh is its default.
func ParseOpener(value string, wait time.Duration, refresh time.Duration) (Opener, error) {
	var opener Opener
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", OpenerOff:
		return Opener{}, nil
	case OpenerSTUN:
		opener.STUN = true
	case OpenerQUICv2:
		opener.QUICv2 = true
	case OpenerAuto:
		opener.STUN, opener.QUICv2 = true, true
	default:
		return Opener{}, E.New("masque: unknown opener: ", value, ` (expected "off", "stun", "quic-v2" or "auto")`)
	}
	opener.Wait, opener.Refresh = wait, refresh
	if opener.Wait == 0 {
		opener.Wait = DefaultOpenerWait
	}
	if opener.Refresh == 0 {
		opener.Refresh = DefaultOpenerRefresh
	}
	return opener, nil
}

// Enabled reports whether the opener sends anything.
func (o Opener) Enabled() bool {
	return o.STUN || o.QUICv2
}

func (o Opener) String() string {
	switch {
	case o.STUN && o.QUICv2:
		return "stun+quic-v2"
	case o.STUN:
		return OpenerSTUN
	case o.QUICv2:
		return OpenerQUICv2
	}
	return OpenerOff
}

// Open sends the opener on conn to destination, before anything else reads conn, waits for the
// answer to the QUIC v2 packet, and returns the conn to go on with: one that sends the opener
// again after a pause (see Refresh), or conn itself when it never does. It has the signature of
// warpscan.MASQUEOpener, so the scanner's probes send what the tunnel sends.
func (o Opener) Open(ctx context.Context, conn net.PacketConn, destination *net.UDPAddr) (net.PacketConn, error) {
	if !o.Enabled() {
		return conn, nil
	}
	if o.STUN {
		for _, check := range STUNConnectivityChecks() {
			if _, err := conn.WriteTo(check, destination); err != nil {
				return nil, E.Cause(err, "send STUN opener")
			}
		}
	}
	if o.QUICv2 {
		if _, err := conn.WriteTo(QUICv2Packet(), destination); err != nil {
			return nil, E.Cause(err, "send QUIC v2 opener")
		}
		o.awaitAnswer(ctx, conn)
	}
	if o.Refresh < 0 {
		return conn, nil
	}
	return &openerConn{PacketConn: conn, opener: o, lastWrite: time.Now()}, nil
}

// awaitAnswer reads one packet, the version negotiation, for up to Wait; nothing else reads conn
// yet, so the answer does not reach QUIC (which would drop it). A conn without read deadlines is
// not waited on.
func (o Opener) awaitAnswer(ctx context.Context, conn net.PacketConn) {
	if o.Wait <= 0 {
		return
	}
	deadline := time.Now().Add(o.Wait)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if conn.SetReadDeadline(deadline) != nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	buffer := make([]byte, 65535)
	_, _, _ = conn.ReadFrom(buffer)
	stop()
	_ = conn.SetReadDeadline(time.Time{})
}

// openerConn sends the opener again before a packet that follows Refresh without one sent.
type openerConn struct {
	net.PacketConn
	opener    Opener
	access    sync.Mutex
	lastWrite time.Time
}

func (c *openerConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.access.Lock()
	idle := time.Since(c.lastWrite)
	c.lastWrite = time.Now()
	c.access.Unlock()
	if idle >= c.opener.Refresh {
		c.sendAgain(addr)
	}
	return c.PacketConn.WriteTo(p, addr)
}

// sendAgain sends the opener without waiting: the STUN pair, or the QUIC v2 packet without STUN
// (the connection's QUIC drops its answer, which names another connection).
func (c *openerConn) sendAgain(addr net.Addr) {
	if c.opener.STUN {
		for _, check := range STUNConnectivityChecks() {
			_, _ = c.PacketConn.WriteTo(check, addr)
		}
		return
	}
	_, _ = c.PacketConn.WriteTo(QUICv2Packet(), addr)
}

func (c *openerConn) Upstream() any {
	return c.PacketConn
}

// OpenerDialer is dialer with opener sent on each packet connection it opens (HTTP/3); its TCP
// connections (HTTP/2) are untouched. Without an opener it is dialer itself.
func OpenerDialer(dialer N.Dialer, opener Opener) N.Dialer {
	if !opener.Enabled() {
		return dialer
	}
	return &openerDialer{Dialer: dialer, opener: opener}
}

type openerDialer struct {
	N.Dialer
	opener Opener
}

func (d *openerDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, err := d.Dialer.ListenPacket(ctx, destination)
	if err != nil {
		return nil, err
	}
	opened, err := d.opener.Open(ctx, conn, destination.UDPAddr())
	if err != nil {
		conn.Close()
		return nil, err
	}
	return opened, nil
}

func (d *openerDialer) Upstream() any {
	return d.Dialer
}

const (
	stunBindingRequest     = 0x0001
	stunMagicCookie        = 0x2112a442
	stunFingerprintXOR     = 0x5354554e
	stunPeerReflexivePrio  = 0x6e7f1eff
	stunAttrUsername       = 0x0006
	stunAttrNetworkCost    = 0xc057
	stunAttrIceControlling = 0x802a
	stunAttrPriority       = 0x0024
	stunAttrIntegrity      = 0x0008
	stunAttrFingerprint    = 0x8028
)

// iceChars are the characters of an ICE username fragment.
const iceChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

// STUNConnectivityChecks are two STUN binding requests shaped as the ICE connectivity checks a
// browser sends, as Aether's: USERNAME (xxxx:yyyy), Chrome's network cost, ICE-CONTROLLING,
// PRIORITY, MESSAGE-INTEGRITY (random: there is no shared password) and a valid FINGERPRINT. The
// two share the username and tie breaker, not the transaction id.
func STUNConnectivityChecks() [2][]byte {
	var random [9]byte
	_, _ = rand.Read(random[:])
	username := make([]byte, 9)
	for i := range username {
		if i == 4 {
			username[i] = ':'
			continue
		}
		username[i] = iceChars[int(random[i])%len(iceChars)]
	}
	tieBreaker := make([]byte, 8)
	_, _ = rand.Read(tieBreaker)
	return [2][]byte{stunConnectivityCheck(username, tieBreaker), stunConnectivityCheck(username, tieBreaker)}
}

func stunConnectivityCheck(username []byte, tieBreaker []byte) []byte {
	message := make([]byte, 20, 108)
	binary.BigEndian.PutUint16(message[0:], stunBindingRequest)
	binary.BigEndian.PutUint32(message[4:], stunMagicCookie)
	_, _ = rand.Read(message[8:20])
	integrity := make([]byte, 20)
	_, _ = rand.Read(integrity)
	priority := binary.BigEndian.AppendUint32(nil, stunPeerReflexivePrio)
	message = stunAttribute(message, stunAttrUsername, username)
	message = stunAttribute(message, stunAttrNetworkCost, []byte{0, 1, 0, 10})
	message = stunAttribute(message, stunAttrIceControlling, tieBreaker)
	message = stunAttribute(message, stunAttrPriority, priority)
	message = stunAttribute(message, stunAttrIntegrity, integrity)
	// the length counts the FINGERPRINT that follows, which covers everything before it
	binary.BigEndian.PutUint16(message[2:], uint16(len(message)-20+8))
	fingerprint := crc32.ChecksumIEEE(message) ^ stunFingerprintXOR
	return stunAttribute(message, stunAttrFingerprint, binary.BigEndian.AppendUint32(nil, fingerprint))
}

func stunAttribute(message []byte, kind uint16, value []byte) []byte {
	message = binary.BigEndian.AppendUint16(message, kind)
	message = binary.BigEndian.AppendUint16(message, uint16(len(value)))
	message = append(message, value...)
	for len(message)%4 != 0 {
		message = append(message, 0)
	}
	return message
}

const (
	quicV2Version    = 0x6b3343cf
	quicV2PacketSize = 1200 // a client's Initial is at least 1200 bytes
)

// QUICv2Packet is a QUIC version 2 Initial-shaped packet of 1200 bytes with random connection
// ids, as Aether's version bait: a server that speaks only version 1 answers with a version
// negotiation, so the flow carries an answer before the real handshake.
func QUICv2Packet() []byte {
	packet := make([]byte, 0, quicV2PacketSize)
	packet = append(packet, 0xc3)
	packet = binary.BigEndian.AppendUint32(packet, quicV2Version)
	ids := make([]byte, 16)
	_, _ = rand.Read(ids)
	packet = append(packet, 8)
	packet = append(packet, ids[:8]...)
	packet = append(packet, 8)
	packet = append(packet, ids[8:]...)
	packet = append(packet, 0) // no token
	remaining := quicV2PacketSize - len(packet) - 2
	packet = binary.BigEndian.AppendUint16(packet, 0x4000|uint16(remaining)) // a 2-byte varint
	number := make([]byte, 4)
	_, _ = rand.Read(number)
	packet = append(packet, number...)
	return packet[:quicV2PacketSize]
}

// legDialer is the dialer of a connect: HTTP/3 sends the opener first.
func (e *Tunnel) legDialer(http2 bool) N.Dialer {
	if http2 {
		return e.options.Dialer
	}
	return OpenerDialer(e.options.Dialer, e.options.Opener)
}
