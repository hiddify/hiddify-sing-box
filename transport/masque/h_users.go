package masque

import (
	"net"
	"net/netip"
	"slices"

	"go4.org/netipx"
)

// PrepareUsers checks other address pools and allowed routes of the users, for a server that runs and has users. apply
// makes them and secrets, by user, those of the server, and ends the tunnels of who is gone, signed in with another secret
// or has an address that is another's now. It returns their names. All other tunnels go on. Who may sign in is asked
// before, by the HTTP server: change that before apply.
func (s *Server) PrepareUsers(addressPools map[string][]netip.Prefix, allowedRoutes map[string][]netip.Prefix, secrets map[string]string) (apply func() (ended []string), err error) {
	options := s.hOptions
	options.UserAddressPools, options.UserAllowedRoutes = addressPools, allowedRoutes
	next, err := NewServer(options) // only to read them
	if err != nil {
		return nil, err
	}
	return func() (ended []string) {
		s.access.Lock()
		defer s.access.Unlock()
		for i, pool := range s.pools {
			pool.setUsers(next.pools[i])
		}
		s.allowedRoutes = next.allowedRoutes
		s.hSecrets = secrets
		for _, current := range s.addresses {
			if !current.ended && s.hEndUnlessCurrent(current) {
				ended = append(ended, current.user)
			}
		}
		return ended
	}, nil
}

// hEndUnlessCurrent ends a tunnel whose user is not the one who signed in any more. Call it with access.
func (s *Server) hEndUnlessCurrent(current *serverSession) bool {
	if s.hSecrets == nil {
		return false
	}
	secret, found := s.hSecrets[current.user]
	if found && secret == current.secret && !slices.ContainsFunc(current.addresses, func(address netip.Addr) bool {
		return slices.ContainsFunc(s.pools, func(pool *addressPool) bool {
			return pool.prefix.Contains(address) && !pool.allows(current.user, address)
		})
	}) {
		return false
	}
	current.ended = true
	for _, address := range current.addresses {
		if s.addresses[address] == current {
			delete(s.addresses, address)
		}
	}
	s.advertisements = slices.DeleteFunc(s.advertisements, func(it *serverSession) bool { return it == current })
	current.cancel(net.ErrClosed)
	return true
}

// setUsers takes the ranges of next. Who has an address keeps it until release.
func (p *addressPool) setUsers(next *addressPool) {
	p.access.Lock()
	defer p.access.Unlock()
	p.shared, p.users = next.shared, next.users
}

func (p *addressPool) allows(username string, address netip.Addr) bool {
	p.access.Lock()
	defer p.access.Unlock()
	cursor := p.users[username]
	if cursor == nil {
		cursor = &p.shared
	}
	return slices.ContainsFunc(cursor.ranges, func(r netipx.IPRange) bool { return r.Contains(address) })
}
