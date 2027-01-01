package wireguard

import (
	"net"
	"reflect"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/hiddify/peeruser"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/crypto/curve25519"
)

var _ adapter.LiveUsersEndpoint = (*Endpoint)(nil)

type hPeerList struct {
	peers     []*wireguard.Peer[struct{}]
	endpoints []wireguard.Endpoint
}

func (w *Endpoint) hStorePeers(options []wireguard.PeerOptions, peers []*wireguard.Peer[struct{}]) {
	w.hPeers.Store(&hPeerList{peers, common.Map(options, func(it wireguard.PeerOptions) wireguard.Endpoint { return it.Endpoint })})
}

func (w *Endpoint) hUsers() []peeruser.Peer {
	return common.Map(w.peers, func(it peerConfig) peeruser.Peer {
		return peeruser.Peer{
			User: it.user, Keys: string(it.options.PublicKey[:]) + string(it.options.PreSharedKey[:]), AllowedIPs: it.options.AllowedIPs,
		}
	})
}

// LiveUsersField implements adapter.LiveUsersEndpoint.
func (w *Endpoint) LiveUsersField() string { return "peers" }

// PrepareLiveUsers implements adapter.LiveUsersEndpoint. It is for a server, whose peers come by
// themselves: one with an address is also a way out, and what goes through it ends with it.
func (w *Endpoint) PrepareLiveUsers(options any) (func() error, error) {
	if !w.started.Load() || w.listenPort == 0 || !w.hServesPeers() || w.system { // the routes of a system interface are of the peers
		return nil, nil
	}
	// reads and checks the peers, and is never started
	next, err := newEndpoint(w.ctx, w.router, w.logger.(log.ContextLogger), w.Tag(), *options.(*option.WireGuardEndpointOptions))
	if err != nil {
		return nil, err
	}
	if !next.hServesPeers() || (next.masks == nil) != (w.masks == nil) {
		return nil, nil
	}
	running := make(map[[32]byte]int, len(w.peers))
	for i, peer := range w.peers {
		running[peer.options.PublicKey] = i
	}
	known := make(map[[32]byte]bool, len(next.peers))
	ownKey, err := curve25519.X25519(w.privateKey[:], curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	for i, peer := range next.peers {
		key := peer.options.PublicKey
		if known[key] || key == [32]byte(ownKey) {
			return nil, E.New("duplicate or own public key of peer ", i)
		}
		known[key] = true
		old, isRunning := running[key]
		if (peer.address.IsValid() || isRunning && w.peers[old].address.IsValid()) && !(isRunning && reflect.DeepEqual(w.peers[old], peer)) {
			return nil, nil
		}
		if isRunning {
			continue
		}
		if _, err = curve25519.X25519(w.privateKey[:], key[:]); err != nil {
			return nil, E.Cause(err, "public key of peer ", i)
		}
	}
	for _, peer := range w.peers {
		if peer.address.IsValid() && !known[peer.options.PublicKey] {
			return nil, nil
		}
	}
	return func() error { return w.updatePeers(next.peers, running) }, nil
}

// hServesPeers says that every peer is known by its addresses in the tunnel.
func (w *Endpoint) hServesPeers() bool {
	return len(w.peers) > 0 && w.legacyRouting && !common.Any(w.peers, func(it peerConfig) bool { return it.address.IsDomain() }) && len(w.fallbackTo) == 0
}

// updatePeers gives the running device other peers: those it has keep their session keys, and the address
// they were last heard from.
func (w *Endpoint) updatePeers(peers []peerConfig, running map[[32]byte]int) error {
	w.bindAccess.Lock() // the end of the endpoint waits for it
	defer w.bindAccess.Unlock()
	if !w.started.Load() {
		return net.ErrClosed // meanwhile: the peers would stay in the closed device
	}
	endpoints := w.hPeers.Load().endpoints
	options := make([]wireguard.PeerOptions, len(peers))
	for i, peer := range peers {
		options[i] = peer.options
		if old, isRunning := running[peer.options.PublicKey]; isRunning && w.peers[old].reserved == peer.reserved {
			options[i].Endpoint = endpoints[old]
		} else {
			options[i].Endpoint = w.link.Endpoint(peer.address, peer.reserved)
		}
	}
	w.peers = peers
	w.peerUsers.Update(w.hUsers())
	wgPeers := make([]*wireguard.Peer[struct{}], len(peers))
	err := w.wgDevice.SetPeers(options, func(index int, peer *wireguard.Peer[struct{}]) { wgPeers[index] = peer })
	if err != nil {
		return err
	}
	w.hStorePeers(options, wgPeers)
	return nil
}
