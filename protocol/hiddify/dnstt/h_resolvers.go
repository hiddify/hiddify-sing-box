package dnstt

import (
	"context"
	"net"
	"sync"

	dnstt "github.com/net2share/vaydns/client"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

// One tunnel over several resolvers without the smart pool (smart_pool: false). VayDNS can
// use several itself since v0.4.1 (Tunnel.Resolvers); this group is from before that, a connection of
// ours that carries the tunnel's DNS messages.

const (
	// resolverMaxUnanswered is how many queries in a row may stay without an answer before a
	// resolver gets only every resolverRetryEvery-th of its turns.
	resolverMaxUnanswered = 50
	resolverRetryEvery    = 20
)

// tunnelResolver is the resolver of a tunnel over resolvers.
func tunnelResolver(resolvers []dnstt.Resolver) dnstt.Resolver {
	if len(resolvers) == 1 {
		return resolvers[0]
	}
	return dnstt.Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
		return openResolverGroup(ctx, resolvers)
	}}
}

// resolverGroup sends each query to the next resolver and returns the answers of all of them.
type resolverGroup struct {
	net.PacketConn // the first resolver's, for the methods the tunnel does not use
	ctx            context.Context
	cancel         context.CancelFunc
	answers        chan []byte

	access  sync.Mutex
	members []*resolverMember
	next    int
}

type resolverMember struct {
	net.PacketConn
	unanswered int
}

// openResolverGroup connects to the resolvers. ctx is the tunnel's: it ends with the connection.
func openResolverGroup(ctx context.Context, resolvers []dnstt.Resolver) (net.PacketConn, error) {
	group := &resolverGroup{answers: make(chan []byte, 64)}
	group.ctx, group.cancel = context.WithCancel(ctx)
	var errs []error
	for _, resolver := range resolvers {
		conn, err := resolver.PacketConn(group.ctx)
		if err != nil {
			errs = append(errs, E.Cause(err, "resolver ", resolver.ResolverAddr))
			continue
		}
		context.AfterFunc(group.ctx, func() { _ = conn.Close() })
		group.members = append(group.members, &resolverMember{PacketConn: conn})
	}
	if len(group.members) == 0 {
		group.cancel()
		return nil, E.Errors(errs...)
	}
	group.PacketConn = group.members[0].PacketConn
	for _, member := range group.members {
		go group.readLoop(member)
	}
	return group, nil
}

// readLoop passes on the answers of member until its connection fails; without any left, the group
// ends, and the tunnel opens a new one.
func (g *resolverGroup) readLoop(member *resolverMember) {
	defer g.remove(member)
	buffer := make([]byte, buf.UDPBufferSize)
	for {
		n, _, err := member.ReadFrom(buffer)
		if err != nil {
			return
		}
		g.access.Lock()
		member.unanswered = 0
		g.access.Unlock()
		select {
		case g.answers <- append([]byte(nil), buffer[:n]...):
		case <-g.ctx.Done():
			return
		}
	}
}

func (g *resolverGroup) remove(member *resolverMember) {
	_ = member.Close()
	g.access.Lock()
	defer g.access.Unlock()
	for i := range g.members {
		if g.members[i] == member {
			g.members = append(g.members[:i], g.members[i+1:]...)
			break
		}
	}
	if len(g.members) == 0 {
		g.cancel()
	}
}

func (g *resolverGroup) pick() *resolverMember {
	g.access.Lock()
	defer g.access.Unlock()
	var member *resolverMember
	for range g.members {
		g.next = (g.next + 1) % len(g.members)
		member = g.members[g.next]
		member.unanswered++
		if member.unanswered < resolverMaxUnanswered || member.unanswered%resolverRetryEvery == 0 {
			break
		}
	}
	return member
}

func (g *resolverGroup) WriteTo(p []byte, addr net.Addr) (int, error) {
	member := g.pick()
	if member == nil {
		return 0, net.ErrClosed
	}
	// a query one resolver did not take is a lost one, which the tunnel sends again; its connection
	// ends in readLoop when it does not recover
	_, _ = member.WriteTo(p, addr)
	return len(p), nil
}

func (g *resolverGroup) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case answer := <-g.answers:
		return copy(p, answer), nil, nil
	case <-g.ctx.Done():
		return 0, nil, net.ErrClosed
	}
}

func (g *resolverGroup) Close() error {
	g.cancel()
	return nil
}
