package dnstt

import (
	"context"
	"github.com/sagernet/sing-box/option"
	"math/rand"
	"net"
	"strings"

	"fmt"

	dnstt "github.com/net2share/vaydns/client"
	"github.com/sagernet/sing-box/common/monitoring"
)

func (c *Outbound) addResolver(resolver dnstt.Resolver) {
	c.mu.Lock()
	if c.pool != nil {
		// Smart pool mode: register the resolver as a pool upstream.
		// c.resolvers stays at the single virtual resolver set up in
		// NewOutbound, so the existing tunnel keeps running — the pool
		// rotates upstreams behind it. No need to invalidate
		// c.mutlitunnel here (unlike the legacy path, which has to
		// rebuild the tunnel when its resolver list changes).
		_ = c.pool.Add(resolverURL(resolver))
	} else {
		// for i := 0; i < c.options.TunnelPerResolver; i++ {
		c.resolvers = append(c.resolvers, resolver)
		c.tunnels = append(c.tunnels, nil)
		// }
		c.mutlitunnel = nil
	}
	c.mu.Unlock()
	if c.ready.set(stateReady) {
		c.logger.InfoContext(c.ctx, "initial resolver ", resolver.ResolverAddr)
		monitoring.Get(c.ctx).TestNow(c.Tag())
	}
}

// resolverURL renders a dnstt.Resolver as the URL form the pool parses.
// UDP resolvers are bare host:port (multidns defaults to UDP/53); DoT gets
// the "dot://" prefix; DoH is already a full https:// URL.
func resolverURL(r dnstt.Resolver) string {
	switch r.ResolverType {
	case dnstt.ResolverTypeDOT:
		return "dot://" + r.ResolverAddr
	default:
		return r.ResolverAddr
	}
}

func (c *Outbound) openStreamImp(ctx context.Context) (net.Conn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.mutlitunnel == nil {
		newtunnel, err := c.createDnsttTunnel(ctx, c.resolvers)
		if err != nil {
			return nil, err
		}
		c.mutlitunnel = newtunnel
	}
	conn, err := c.mutlitunnel.OpenStream()
	if err != nil {
		// the tunnel does not reconnect by itself: once its session is closed or stuck, every
		// stream fails on it, so drop it and the next one builds a new tunnel
		c.mutlitunnel.Close()
		c.mutlitunnel = nil
		return nil, err
	}
	return conn, nil
}
func (c *Outbound) OpenStream(ctx context.Context) (net.Conn, error) {
	var err error
	var conn net.Conn
	for range 3 {
		conn, err = c.openStreamImp(ctx)
		if err == nil {
			return conn, nil
		}
	}
	return nil, err
}
func (c *Outbound) OpenStreamSingleResolver(ctx context.Context) (net.Conn, error) {
	// dnsttConfig := streamSettings.ProtocolSettings.(*Config)
	c.mu.Lock()
	defer c.mu.Unlock()
	// c.tunnel_index = (c.tunnel_index + 1) % len(c.tunnels)
	var lasterr error
	for i := 0; i < max(5, len(c.tunnels)); i++ {
		tunnel_index := rand.Intn(len(c.resolvers)) // 0 <= x < n
		tunnel := c.tunnels[tunnel_index]
		if tunnel == nil {
			if newtunnel, err := c.createDnsttTunnel(ctx, []dnstt.Resolver{c.resolvers[tunnel_index]}); err != nil {
				lasterr = err
				c.logger.DebugContext(ctx, "tunnel [", tunnel_index, "]  failed resolver ", c.resolvers[tunnel_index].ResolverAddr)
			} else {
				c.tunnels[tunnel_index] = newtunnel
				tunnel = newtunnel
				c.logger.InfoContext(ctx, "tunnel [", tunnel_index, "] resolver ", c.resolvers[tunnel_index].ResolverAddr)

				// return tunnel, nil
			}
		}
		if tunnel != nil {
			if conn, err := tunnel.OpenStream(); err == nil {
				// return &LoggingConn{Conn: stream, outbound: h, tunnel_index: h.tunnel_index}, nil
				return conn, nil
			} else {
				lasterr = err
			}
			tunnel.Close()
			c.tunnels[tunnel_index] = nil
		}
	}
	return nil, lasterr
}
func (c *Outbound) createDnsttTunnel(ctx context.Context, resolver []dnstt.Resolver) (*dnstt.Tunnel, error) {
	tServer, err := newTunnelServer(c.options)
	if err != nil {
		return nil, err
	}

	tunnel, err := dnstt.NewTunnel(resolver, tServer)
	if err != nil {
		return nil, fmt.Errorf("failed to create tunnel: %w", err)
	}
	if c.options.OpenStreamTimeout != nil {
		tunnel.OpenStreamTimeout = c.options.OpenStreamTimeout.Build()
	}
	if c.options.MaxStreams != nil {
		tunnel.MaxStreams = *c.options.MaxStreams
	}
	if c.options.ReconnectMinDelay != nil {
		tunnel.ReconnectMinDelay = c.options.ReconnectMinDelay.Build()
	}
	if c.options.ReconnectMaxDelay != nil {
		tunnel.ReconnectMaxDelay = c.options.ReconnectMaxDelay.Build()
	}
	if c.options.SessionCheckInterval != nil {
		tunnel.SessionCheckInterval = c.options.SessionCheckInterval.Build()
	}
	if c.options.IdleTimeout != nil {
		tunnel.IdleTimeout = c.options.IdleTimeout.Build()
	}
	if c.options.KeepAlive != nil {
		tunnel.KeepAlive = c.options.KeepAlive.Build()
	}
	if c.options.HandshakeTimeout != nil {
		tunnel.HandshakeTimeout = c.options.HandshakeTimeout.Build()
	}

	if err := tunnel.InitiateResolverConnection(); err != nil {
		return nil, fmt.Errorf("failed to initiate connection to resolver: %w", err)
	}

	if err := tunnel.InitiateDNSPacketConn(tServer.Addr); err != nil {
		return nil, fmt.Errorf("failed to initiate DNS packet connection: %w", err)
	}

	// c.logger.DebugContext(c.ctx, "effective MTU %d", tServer.MTU)

	if err := tunnel.InitiateKCPConn(tServer.MTU); err != nil {
		return nil, fmt.Errorf("failed to initiate KCP connection: %w", err)
	}

	// c.logger.DebugContext(c.ctx, "established KCP conn")
	if err := tunnel.InitiateNoiseChannel(); err != nil {
		// c.logger.WarnContext(c.ctx, "failed to establish Noise channel: %v", err)
		return nil, fmt.Errorf("failed to initiate noise channel: %w", err)
	}

	// c.logger.DebugContext(c.ctx, "established Noise channel")

	if err := tunnel.InitiateSmuxSession(); err != nil {
		return nil, fmt.Errorf("failed to initiate smux session: %w", err)
	}
	// c.logger.DebugContext(c.ctx, "established smux session")
	return tunnel, nil
}

// newTunnelServer builds the tunnel server settings from the options.
func newTunnelServer(options option.DnsttOptions) (dnstt.TunnelServer, error) {
	// a key pasted from a panel or a file can end in a newline
	tServer, err := dnstt.NewTunnelServer(strings.TrimSpace(options.Domain), strings.TrimSpace(options.PublicKey))
	if err != nil {
		return tServer, fmt.Errorf("invalid tunnel server: %w", err)
	}
	if options.MTU != nil {
		tServer.MTU = *options.MTU
	}
	tServer.DnsttCompat = options.DnsttCompat
	if options.ClientIDSize != nil {
		tServer.ClientIDSize = *options.ClientIDSize
	}
	if options.MaxNumLabels != nil {
		tServer.MaxNumLabels = *options.MaxNumLabels
	}
	if options.RPS != nil {
		tServer.RPS = *options.RPS
	}
	if options.MaxQnameLen != nil {
		tServer.MaxQnameLen = *options.MaxQnameLen
	}
	tServer.RecordType = options.RecordType // was only used to name the saved resolver list
	return tServer, nil
}
