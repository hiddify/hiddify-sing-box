package awg

import (
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/sagernet/sing-box/hiddify/peerfallback"
)

// One handshake for each connection to the peer.
//
// Setting a peer's address, connecting the bind there again and the MTU discovery that follows each
// started a handshake of its own, dropping the one before it. The peer answered the first, which was
// no longer known here, and refused the second, sent within milliseconds, as a replay or a flood
// (WireGuard takes one in 20 ms). Nothing went through until the device's retry 5 seconds later:
// after every start with a peer given by a domain, and every move to a fallback address
// (hiddify-app#3039).

// StartHandshake starts a handshake with the only peer, unless one is on its way: the tunnel
// otherwise connects with its first packet.
func (d *Device) StartHandshake() {
	d.path.startHandshake(false)
}

// HasHandshake reports whether a peer has completed a handshake since the device started.
func (d *Device) HasHandshake() bool {
	return !d.lastHandshake().IsZero()
}

func (d *Device) lastHandshake() time.Time {
	state, err := d.IpcGet()
	if err != nil {
		return time.Time{}
	}
	handshake, _ := peerfallback.ParseStatus(state)
	return handshake
}

// redirectPeer sets the address of the peer and starts a handshake there. The session keys go
// first: setting the address may start the handshake itself, for the packets that wait, and the
// device then does not start another.
func (d *Device) redirectPeer(publicKey device.NoisePublicKey, address netip.AddrPort) error {
	peer := d.awgDevice.LookupPeer(publicKey)
	if peer != nil {
		peer.ExpireCurrentKeypairs() // lets the handshake go at once, not at the next retry in 5 seconds
	}
	if err := d.awgDevice.IpcSet("public_key=" + hex.EncodeToString(publicKey[:]) + "\nupdate_only=true\nendpoint=" + address.String()); err != nil {
		return err
	}
	if peer != nil {
		peer.SendHandshakeInitiation(false)
	}
	return nil
}

// connectTo makes address the only peer's: the bind connects to it, and a handshake starts there.
// p.bind is not nil.
func (p *devicePath) connectTo(address netip.AddrPort) error {
	p.handshakeAccess.Lock() // the reconnect reports a path change, which asks for a handshake too
	defer p.handshakeAccess.Unlock()
	p.bind.setPeer(address)
	bindErr := p.device.awgDevice.BindUpdate()
	p.handshakeOn = p.bind.connection()
	err := errors.Join(bindErr, p.device.redirectPeer(p.publicKey, address))
	p.hurryLocked()
	return err
}

// startHandshake starts a handshake with the peer; renew drops the session keys, so it goes at
// once (WireGuard otherwise sends at most one in 5 seconds) and the server learns the new path. They
// are dropped once for each connection to the peer.
func (p *devicePath) startHandshake(renew bool) {
	if p.publicKey == (device.NoisePublicKey{}) || p.device.awgDevice == nil {
		return
	}
	p.handshakeAccess.Lock()
	defer p.handshakeAccess.Unlock()
	peer := p.device.awgDevice.LookupPeer(p.publicKey)
	if peer == nil {
		return
	}
	if renew && p.bind != nil {
		connection := p.bind.connection()
		renew = connection != p.handshakeOn
		p.handshakeOn = connection
	}
	if renew {
		peer.ExpireCurrentKeypairs()
	}
	peer.SendHandshakeInitiation(false)
	p.hurryLocked()
}

// noteConnection counts a connection to the peer; b.mutex is held.
func (b *bind_adapter) noteConnection() {
	b.conns++
	b.connsAt = time.Now()
}

// connection numbers the bind's connections to the peer: it changes when one is made again.
func (b *bind_adapter) connection() uint64 {
	connection, _ := b.connectionSince()
	return connection
}

func (b *bind_adapter) connectionSince() (uint64, time.Time) {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return b.conns, b.connsAt
}

// WaitHandshake returns once a peer has completed a handshake, or false after wait or when ctx ends.
// It looks when a packet comes from the peer, which wakes nothing while the peer is silent.
func (d *Device) WaitHandshake(ctx context.Context, wait time.Duration) bool {
	const (
		processing = 2 * time.Millisecond // the device takes a moment to read the answer
		looks      = 10
		unheard    = time.Second // in case it took longer
	)
	var heard chan struct{}
	idle := 100 * time.Millisecond // a bind that does not tell
	if bind, isBind := d.bind.(*bind_adapter); isBind {
		heard, idle = bind.heard, unheard
	}
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	next := time.NewTimer(idle)
	defer next.Stop()
	for soon := 0; ; {
		if d.HasHandshake() {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-deadline.C:
			return false
		case <-heard:
			soon = looks
		case <-next.C:
		}
		if soon > 0 {
			soon--
			next.Reset(processing)
		} else {
			next.Reset(idle)
		}
	}
}

// noteHeard tells WaitHandshake that a packet came.
func (b *bind_adapter) noteHeard() {
	select {
	case b.heard <- struct{}{}:
	default:
	}
}

// The first handshake with an address goes again after handshakeRetry when it is not answered, at
// most handshakeRetries times: WireGuard waits 5 seconds, and a first packet is lost often enough on
// a mobile network. Then the device's own retries go on, with time for a peer whose answers take
// longer than handshakeRetry: a new handshake drops the answer to the last. A rekey_timeout in the
// config is the user's own timing, and stays.
var handshakeRetry = 2 * time.Second // a variable for tests

const handshakeRetries = 2

// hurryLocked watches the handshake just started on the bind's connection; p.handshakeAccess is held.
func (p *devicePath) hurryLocked() {
	if p.bind == nil || strings.Contains(p.device.ipcConfig, "\nrekey_timeout=") {
		return
	}
	connection, since := p.bind.connectionSince()
	if p.hurried == connection {
		return
	}
	p.hurried = connection
	p.hurryAfter(connection, since, handshakeRetries)
}

func (p *devicePath) hurryAfter(connection uint64, since time.Time, retries int) {
	time.AfterFunc(handshakeRetry, func() {
		p.handshakeAccess.Lock()
		defer p.handshakeAccess.Unlock()
		if p.ctx.Err() != nil || p.bind.connection() != connection || p.device.lastHandshake().After(since) {
			return
		}
		peer := p.device.awgDevice.LookupPeer(p.publicKey)
		if peer == nil { // closed
			return
		}
		// while the detour is dialed the first one is kept: two would arrive together
		if p.bind.connected() {
			peer.ExpireCurrentKeypairs()
			peer.SendHandshakeInitiation(false)
		}
		if retries > 1 {
			p.hurryAfter(connection, since, retries-1)
		}
	})
}

// connected reports whether the bind has a connection to send through.
func (b *bind_adapter) connected() bool {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return b.conn4 != nil || b.conn6 != nil
}
