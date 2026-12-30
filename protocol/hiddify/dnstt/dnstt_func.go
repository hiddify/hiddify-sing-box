package dnstt

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand"
	"net"
	"strings"
	"time"

	dnstt "github.com/net2share/vaydns/client"
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
)

func (c *Outbound) addResolver(resolver dnstt.Resolver) {
	var unused *sharedTunnel
	c.mu.Lock()
	// for i := 0; i < c.options.TunnelPerResolver; i++ {
	c.resolvers = append(c.resolvers, resolver)
	c.tunnels = append(c.tunnels, nil)
	// }
	unused = c.renewLocked(&c.shared)
	c.mu.Unlock()
	if unused != nil {
		unused.close()
	}
	c.setReady()
}

func (c *Outbound) setReady() {
	if c.ready.set(stateReady) {
		monitoring.Get(c.ctx).TestNow(c.Tag())
	}
}

func (c *Outbound) openStreamImp(ctx context.Context) (net.Conn, error) {
	return c.openStreamOn(ctx, &c.shared)
}
func (c *Outbound) OpenStream(ctx context.Context) (net.Conn, error) {
	var err error
	var conn net.Conn
	for range 3 {
		conn, err = c.openStreamImp(ctx)
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil || c.ctx.Err() != nil {
			break
		}
	}
	return nil, err
}
func (c *Outbound) OpenStreamSingleResolver(ctx context.Context) (net.Conn, error) {
	// dnsttConfig := streamSettings.ProtocolSettings.(*Config)
	// c.tunnel_index = (c.tunnel_index + 1) % len(c.tunnels)
	c.mu.Lock()
	tries := max(5, len(c.tunnels))
	c.mu.Unlock()
	var lasterr error
	for range tries {
		c.mu.Lock()
		tunnel_index := rand.Intn(len(c.resolvers)) // 0 <= x < n
		slot := c.tunnels[tunnel_index]
		if slot == nil {
			slot = &tunnelSlot{resolvers: []dnstt.Resolver{c.resolvers[tunnel_index]}}
			c.tunnels[tunnel_index] = slot
		}
		c.mu.Unlock()
		conn, err := c.openStreamOn(ctx, slot)
		if err == nil {
			return conn, nil
		}
		lasterr = err
		if ctx.Err() != nil || c.ctx.Err() != nil {
			break
		}
		c.logger.DebugContext(ctx, "tunnel [", tunnel_index, "]  failed resolver ", slot.resolvers[0].ResolverAddr, ": ", err)
	}
	return nil, lasterr
}

// createDnsttTunnel connects a tunnel to the server through resolvers.
func (c *Outbound) createDnsttTunnel(resolvers []dnstt.Resolver) (*dnstt.Tunnel, error) {
	if c.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	tunnel, err := newTunnel(c.options, tunnelResolver(resolvers))
	if err != nil {
		return nil, err
	}
	tunnel.OnState = func(state dnstt.State, err error) {
		if err != nil {
			c.logger.DebugContext(c.ctx, "tunnel ", state, ": ", err)
		}
	}
	if err = tunnel.Connect(c.ctx); err != nil {
		_ = tunnel.Close()
		return nil, fmt.Errorf("failed to connect the tunnel: %w", err)
	}
	return tunnel, nil
}

const (
	// formerIdleTimeout was VayDNS's default. A config with only a keepalive relies on it: the
	// default is 10 seconds now, and a keepalive longer than the idle timeout is an error.
	formerIdleTimeout = time.Minute
	// lowMemoryBuffer limits what waits in a tunnel for connections that do not read, for a VPN
	// extension with little memory (VayDNS's default is 16 MB).
	lowMemoryBuffer = 4 << 20
)

// newTunnel is a tunnel with the settings of the options, not connected yet.
func newTunnel(options option.DnsttOptions, resolver dnstt.Resolver) (*dnstt.Tunnel, error) {
	tServer, err := newTunnelServer(options)
	if err != nil {
		return nil, err
	}
	tunnel := &dnstt.Tunnel{
		Resolver:     resolver,
		TunnelServer: tServer,
		Logger:       slog.New(slog.DiscardHandler), // its errors reach us through OnState and Connect
	}
	if common.LowMemory {
		tunnel.MaxSessionBuffer = lowMemoryBuffer
	}
	if options.OpenStreamTimeout != nil {
		tunnel.OpenStreamTimeout = options.OpenStreamTimeout.Build()
	}
	if options.MaxStreams != nil {
		tunnel.MaxStreams = *options.MaxStreams
	}
	if options.ReconnectMinDelay != nil {
		tunnel.ReconnectMinDelay = options.ReconnectMinDelay.Build()
	}
	if options.ReconnectMaxDelay != nil {
		tunnel.ReconnectMaxDelay = options.ReconnectMaxDelay.Build()
	}
	if options.SessionCheckInterval != nil {
		tunnel.SessionCheckInterval = options.SessionCheckInterval.Build()
	}
	if options.KeepAlive != nil {
		tunnel.KeepAlive = options.KeepAlive.Build()
	}
	if options.IdleTimeout != nil {
		tunnel.IdleTimeout = options.IdleTimeout.Build()
	} else if !options.DnsttCompat && tunnel.KeepAlive > dnstt.DefaultIdleTimeout {
		tunnel.IdleTimeout = formerIdleTimeout
	}
	if options.HandshakeTimeout != nil {
		tunnel.HandshakeTimeout = options.HandshakeTimeout.Build()
	}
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
