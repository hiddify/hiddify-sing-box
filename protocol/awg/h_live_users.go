package awg

import (
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/hiddify/peeruser"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

var _ adapter.LiveUsersEndpoint = (*Endpoint)(nil)

func liveUsers(peers []option.AwgPeerOptions) []peeruser.Peer {
	return common.Map(peers, func(it option.AwgPeerOptions) peeruser.Peer {
		return peeruser.Peer{User: it.Username, Keys: it.PublicKey + " " + it.PresharedKey, AllowedIPs: it.AllowedIPs}
	})
}

// LiveUsersField implements adapter.LiveUsersEndpoint.
func (w *Endpoint) LiveUsersField() string { return "peers" }

// PrepareLiveUsers implements adapter.LiveUsersEndpoint. It is for a server: the peers of a client are its way out.
func (w *Endpoint) PrepareLiveUsers(options any) (func() error, error) {
	next := *options.(*option.AwgEndpointOptions)
	if !w.deviceStarted.Load() || next.ListenPort == 0 || next.UseIntegratedTun || // the routes of a system interface are of the peers
		!servesPeers(w.hOptions) || !servesPeers(next) {
		return nil, nil
	}
	config, err := peerChanges(w.hOptions.Peers, next.Peers)
	if err != nil {
		return nil, err
	}
	if sharesAddresses(w.hOptions.Peers) || sharesAddresses(next.Peers) {
		return nil, nil
	}
	return func() error {
		w.hOptions = next
		w.peerUsers.Update(liveUsers(next.Peers))
		return w.Device.SetPeers(config)
	}, nil
}

// servesPeers says that every peer is known by its addresses and comes by itself.
func servesPeers(options option.AwgEndpointOptions) bool {
	return len(options.Peers) > 0 && common.All(options.Peers, func(it option.AwgPeerOptions) bool {
		return it.Address == "" && len(it.AllowedIPs) > 0 && len(it.Reserved) == 0
	})
}

// sharesAddresses says that a range of addresses is of two peers. In the device it is of the one written last, so it
// would have to be written again for each change of either.
func sharesAddresses(peers []option.AwgPeerOptions) bool {
	owners := make(map[netip.Prefix]bool)
	for _, peer := range peers {
		for _, prefix := range peer.AllowedIPs {
			prefix = prefix.Masked()
			if owners[prefix] {
				return true
			}
			owners[prefix] = true
		}
	}
	return false
}

// peerChanges is the UAPI configuration that makes the old peers the new ones. A peer with another
// pre-shared key is a new one: a device goes on with the session of the old key.
func peerChanges(oldPeers []option.AwgPeerOptions, newPeers []option.AwgPeerOptions) (string, error) {
	running := make(map[string]option.AwgPeerOptions, len(oldPeers))
	for i, peer := range oldPeers {
		key, err := peerKey(peer.PublicKey)
		if err != nil {
			return "", E.Cause(err, "public key of peer ", i)
		}
		running[key] = peer
	}
	var removed, changed, added strings.Builder
	known := make(map[string]bool, len(newPeers))
	for i, peer := range newPeers {
		key, err := peerKey(peer.PublicKey)
		if err != nil {
			return "", E.Cause(err, "public key of peer ", i)
		}
		if known[key] {
			return "", E.New("duplicate public key of peer ", i)
		}
		known[key] = true
		old, isRunning := running[key]
		if isRunning && old.PresharedKey == peer.PresharedKey {
			delete(running, key)
			if old.PersistentKeepaliveInterval != peer.PersistentKeepaliveInterval || !slices.Equal(old.AllowedIPs, peer.AllowedIPs) {
				changed.WriteString("public_key=" + key + "\nreplace_allowed_ips=true\n")
				writePeer(&changed, peer)
			}
			continue
		}
		added.WriteString("public_key=" + key + "\n")
		if peer.PresharedKey != "" {
			presharedKey, err := peerKey(peer.PresharedKey)
			if err != nil {
				return "", E.Cause(err, "pre-shared key of peer ", i)
			}
			added.WriteString("preshared_key=" + presharedKey + "\n")
		}
		writePeer(&added, peer)
	}
	for key := range running {
		removed.WriteString("public_key=" + key + "\nremove=true\n")
	}
	return removed.String() + changed.String() + added.String(), nil
}

func writePeer(config *strings.Builder, peer option.AwgPeerOptions) {
	config.WriteString("persistent_keepalive_interval=" + strconv.Itoa(int(peer.PersistentKeepaliveInterval)) + "\n")
	for _, prefix := range peer.AllowedIPs {
		config.WriteString("allowed_ip=" + prefix.String() + "\n")
	}
}

// peerKey is a key as the device writes it.
func peerKey(key string) (string, error) {
	content, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return "", err
	}
	if len(content) != 32 {
		return "", E.New("a key has 32 bytes, this one ", len(content))
	}
	return hex.EncodeToString(content), nil
}
