package outbound

import (
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

// CloseIdleConnections is called when the device goes to sleep (route.ReferenceManager). The real outbound
// is closed at once when nothing uses it: lazyLinger would keep its session meanwhile, and a server of a
// QUIC protocol sends a keepalive through it every 10 seconds, each of which wakes the phone. The linger
// runs on a clock that stands still while an iPhone sleeps, so 30 seconds of it took minutes of such
// wakes. One in use closes the sessions in it that are idle, if it has any.
func (l *Lazy) CloseIdleConnections() {
	l.access.Lock()
	inner, inUse := l.inner, l.users > 0
	if !inUse {
		l.idleAt = time.Time{}
	}
	l.access.Unlock()
	switch {
	case inner == nil:
	case inUse:
		if keeper, isKeeper := inner.(adapter.IdleConnectionKeeper); isKeeper {
			keeper.CloseIdleConnections()
		}
	default:
		l.unload(false)
	}
}

// asleep says whether the device sleeps. A connection that ends meanwhile, one that was open before or one of an app in
// the background, leaves nothing behind that wakes the phone.
func (l *Lazy) asleep() bool {
	manager := service.FromContext[pause.Manager](l.ctx)
	return manager != nil && manager.IsDevicePaused()
}
