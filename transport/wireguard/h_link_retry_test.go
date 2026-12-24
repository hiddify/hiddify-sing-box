package wireguard

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"github.com/stretchr/testify/require"
)

// hNoNetworkDialer is the direct dialer: it opens no socket while there is no network.
type hNoNetworkDialer struct {
	hLoopbackDialer
	offline *atomic.Bool
	opened  *atomic.Int32
}

func (d *hNoNetworkDialer) UDPListenerControl() (control.Func, bool) {
	return func(network, address string, conn syscall.RawConn) error {
		if d.offline.Load() {
			return errors.New("no available network interface")
		}
		d.opened.Add(1)
		return nil
	}, false
}

// The network came back before its interface was usable: the bind could not be opened, and nothing
// tried again, so the tunnel stayed dead.
func TestH_BindOpensAgainAfterItFailed(t *testing.T) {
	for name, fail := range map[string]func(ep *Endpoint){
		"network wake": func(ep *Endpoint) {
			ep.updateNetworkPause(false)
		},
		"bind update": func(ep *Endpoint) {
			require.Error(t, ep.BindUpdate())
		},
		"resume from idle": func(ep *Endpoint) {
			ep.SetIdle(false)
		},
	} {
		for retryName, retry := range map[string]func(ep *Endpoint){
			"network change": func(ep *Endpoint) { ep.BindUpdate() },
			"connection":     func(ep *Endpoint) { ep.resume() },
		} {
			t.Run(name+", then a "+retryName, func(t *testing.T) {
				ctx, cancel := context.WithCancel(pause.WithDefaultManager(service.ContextWithDefaultRegistry(context.Background())))
				defer cancel()
				var offline atomic.Bool
				var opened atomic.Int32
				ep, err := NewEndpoint(EndpointOptions{
					Context:    ctx,
					Logger:     logger.NOP(),
					Dialer:     &hNoNetworkDialer{offline: &offline, opened: &opened},
					MTU:        1280,
					Address:    []netip.Prefix{netip.MustParsePrefix("10.67.0.2/32")},
					PrivateKey: hKey(t).String(),
					Peers: []PeerOptions{{
						Endpoint:   M.ParseSocksaddr("127.0.0.1:9"),
						PublicKey:  hKey(t).PublicKey().String(),
						AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.67.0.0/24")},
					}},
				})
				require.NoError(t, err)
				defer ep.Close()
				require.NoError(t, ep.Initialize(nil))
				require.NoError(t, ep.Start(false))
				require.NoError(t, ep.Start(true))
				require.Eventually(t, func() bool { return opened.Load() > 0 }, 5*time.Second, 10*time.Millisecond)

				if name != "bind update" {
					ep.device.Load().Down()
				}
				ep.idle.Store(name == "resume from idle")
				offline.Store(true)
				fail(ep)

				offline.Store(false)
				before := opened.Load()
				require.Eventually(t, func() bool {
					retry(ep)
					return opened.Load() > before
				}, 3*time.Second, 50*time.Millisecond, "the bind stays closed")
			})
		}
	}
}
