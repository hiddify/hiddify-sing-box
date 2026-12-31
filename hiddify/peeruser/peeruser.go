// Package peeruser finds the user of a WireGuard peer from a connection's tunnel source address.
//
// WireGuard only accepts a packet from a peer when its source address is in that peer's allowed
// IPs (cryptokey routing), so the source address of an inbound connection identifies the peer.
// Setting the user on the connection metadata makes the per-user accounting (V2Ray API stats,
// Clash API) and auth_user route rules work as they do for user-based inbounds.
//
// The peers of a server can change while it runs. The connections of a peer that is gone, or has
// another name, keys or addresses, end then, and those of the others stay.
package peeruser

import (
	"io"
	"net/netip"
	"strings"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-tun"
	N "github.com/sagernet/sing/common/network"

	"github.com/gaissmai/bart"
)

type Peer struct {
	User       string
	Keys       string // the public and the pre-shared key
	AllowedIPs []netip.Prefix
}

// Users are the peers of an endpoint; nil has none, and lets every connection in without a user.
type Users struct {
	users  *inbound.Users
	routes atomic.Pointer[bart.Table[int]] // to the number in users, the most specific prefix first, as WireGuard picks the peer for an address
}

func New(peers []Peer) *Users {
	if len(peers) == 0 {
		return nil
	}
	users, numbers := inbound.NewUsers(liveUsers(peers))
	u := &Users{users: users}
	u.route(peers, numbers)
	return u
}

func liveUsers(peers []Peer) (names []string, secrets []string) {
	for _, peer := range peers {
		// an address that moves to another peer takes no connection with it
		secret := strings.Builder{}
		secret.WriteString(peer.Keys)
		for _, prefix := range peer.AllowedIPs {
			secret.WriteString(" " + prefix.String())
		}
		names = append(names, peer.User)
		secrets = append(secrets, secret.String())
	}
	return
}

func (u *Users) route(peers []Peer, numbers []int) {
	routes := new(bart.Table[int])
	for i, peer := range peers {
		for _, prefix := range peer.AllowedIPs {
			routes.Insert(prefix.Masked(), numbers[i])
		}
	}
	u.routes.Store(routes)
}

// Update takes another list of peers. Call it before the device has the list: a peer must be known here
// when its first connection comes.
func (u *Users) Update(peers []Peer) {
	numbers, apply := u.users.Update(liveUsers(peers))
	u.route(peers, numbers)
	apply()
}

func (u *Users) number(source netip.Addr) (int, bool) {
	return u.routes.Load().Lookup(source.Unmap())
}

// Lookup returns the user of the peer the address belongs to, or "".
func (u *Users) Lookup(source netip.Addr) string {
	if u == nil || !source.IsValid() {
		return ""
	}
	number, loaded := u.number(source)
	if !loaded {
		return ""
	}
	return u.users.Name(number)
}

// Enter notes a connection from source, to end it when its peer goes. It returns the peer's user and the
// close handler to use from now on, or false when the peer is not there any more.
func (u *Users) Enter(source netip.Addr, conn io.Closer, onClose N.CloseHandlerFunc) (string, N.CloseHandlerFunc, bool) {
	if u == nil || !source.IsValid() {
		return "", onClose, true
	}
	number, loaded := u.number(source)
	if !loaded {
		return "", onClose, false
	}
	return u.users.Enter(number, conn, onClose)
}

// EnterFlow is Enter for a flow, judged with the name user.
func (u *Users) EnterFlow(source netip.Addr, user string, verdict tun.FlowVerdict) tun.FlowVerdict {
	if u == nil || !source.IsValid() {
		return verdict
	}
	number, loaded := u.number(source)
	if !loaded {
		return tun.FlowVerdict{Action: tun.ActionDrop}
	}
	return u.users.EnterFlow(number, user, verdict)
}

// Count is the number of connections that are open.
func (u *Users) Count() int {
	return u.users.Count()
}
