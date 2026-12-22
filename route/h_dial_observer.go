package route

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// hDialObserver is what hears how the connections through the outbounds go (the outbound
// monitoring, for its failure check), or nil; set at start, as the monitoring is registered in
// box.New, after the connection manager.
func (m *ConnectionManager) hStartDialObserver() {
	m.hDial = service.FromContext[adapter.DialObserver](m.ctx)
}

// hErrNoAnswer: the outbound ended a connection before any byte came back, while the app had
// spoken and still waited.
var hErrNoAnswer = errors.New("closed before any answer")

// hErrSilent: no byte came back within hAnswerWait of the app's first one, and the app still waited.
var hErrSilent = E.New("no answer in ", hAnswerWait)

// hAnswerWait is how long a connection may stay unanswered before it counts as failed. A dead
// exit is as often silent as it hangs up, and then the app is the one that ends the connection,
// which says nothing. It stays open: an answer that comes later counts too, and clears the failure.
const hAnswerWait = 6 * time.Second

// hObserveDial tells the dial observer how a connection through this went: err is why it failed
// (to open, or closed before any answer), nil once the destination answered through it. this is
// the outbound that carried it (the member a per-connection group chose, which dials through the
// connection manager itself), and the destination counts by host, so many connections to one
// site that fails are one failure.
func (m *ConnectionManager) hObserveDial(this N.Dialer, metadata *adapter.InboundContext, err error) {
	if m.hDial == nil {
		return
	}
	outbound, isOutbound := this.(adapter.Outbound)
	if !isOutbound {
		return
	}
	destination := metadata.Domain // one site behind several addresses is one failure
	if destination == "" {
		destination = metadata.Destination.AddrString()
	}
	m.hDial.ObserveDial(outbound.Tag(), destination, err)
}

// hAnswerWatch follows a connection that opened through an outbound, for the dial observer. An
// open says little: many proxies (VLESS, VMess, Trojan, Shadowsocks) open a connection at once,
// before their server has even seen the request, so a server that takes every connection and
// closes it unanswered opens all of them (hiddify-app #2991). The connection counts as answered
// when the destination's first byte comes back, and as failed when the outbound ends it before
// that, after the app sent something and before the app ended its own side, or when nothing came
// back within hAnswerWait.
type hAnswerWatch struct {
	m        *ConnectionManager
	this     N.Dialer
	metadata *adapter.InboundContext
	sent     atomic.Bool
	answered atomic.Bool
	over     atomic.Bool // ended, or already counted as failed
}

// hWatchAnswer wraps remote, the connection to the destination through this, so the counts of
// the copies tell the watch what went each way; it adds nothing to a copy but two counters, and
// the copies still reach remote's own reader and writer. Without a dial observer, or for what is
// not an outbound, remote is returned as it is, with a nil watch.
func (m *ConnectionManager) hWatchAnswer(this N.Dialer, metadata *adapter.InboundContext, remote net.Conn) (net.Conn, *hAnswerWatch) {
	if m.hDial == nil {
		return remote, nil
	}
	if _, isOutbound := this.(adapter.Outbound); !isOutbound {
		return remote, nil
	}
	watch := &hAnswerWatch{m: m, this: this, metadata: metadata}
	return bufio.NewCounterConn(remote, []N.CountFunc{watch.read}, []N.CountFunc{watch.wrote}), watch
}

func (w *hAnswerWatch) read(n int64) {
	if n > 0 && !w.answered.Load() && !w.answered.Swap(true) {
		w.m.hObserveDial(w.this, w.metadata, nil)
	}
}

func (w *hAnswerWatch) wrote(n int64) {
	if n > 0 && !w.sent.Load() {
		if !w.sent.Swap(true) {
			time.AfterFunc(hAnswerWait, w.stillSilent)
		}
	}
}

func (w *hAnswerWatch) stillSilent() {
	if !w.answered.Load() && !w.over.Swap(true) {
		w.m.hObserveDial(w.this, w.metadata, hErrSilent)
	}
}

// downloadEnded is told that the copy from the destination ended with err (nil at EOF);
// appEnded says the copy from the app had ended first. A connection never answered fails here,
// unless the app said nothing (a preconnect the destination dropped) or ended it itself.
func (w *hAnswerWatch) downloadEnded(err error, appEnded bool) {
	if w == nil || w.over.Swap(true) || w.answered.Load() || appEnded || !w.sent.Load() {
		return
	}
	if err == nil {
		err = hErrNoAnswer
	}
	w.m.hObserveDial(w.this, w.metadata, err)
}

// hDownloadCopy is connectionCopy from the destination to the app, telling watch how it ended.
func (m *ConnectionManager) hDownloadCopy(ctx context.Context, remote net.Conn, conn net.Conn, watch *hAnswerWatch, done *atomic.Bool, onClose N.CloseHandlerFunc) {
	_, err := bufio.CopyWithIncreateBuffer(conn, remote, bufio.DefaultIncreaseBufferAfter, bufio.DefaultBatchSize)
	watch.downloadEnded(err, done.Load())
	m.finishConnectionCopy(ctx, remote, conn, err, true, done, onClose)
}
