package warp

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/hiddify/warpscan"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// A filter may let the handshake of a tunnel through and drop what follows, as mobile networks in Iran do with
// WireGuard. The tunnel then looks connected, and nothing works. The endpoint went by the handshake alone:
// auto mode counted such a tunnel as one that works on the network, took it first at the next start, without a
// race, and never tried another one; the scanner kept its endpoint and noise.
//
// So a tunnel whose handshake is through downloads a little (as the data check of MASQUE does), and is ready
// only then. When nothing comes, auto mode goes on without it, and the scanner without its endpoint and noise.
// Only silence counts: a server that refuses or sends less shows that the tunnel carries data.
//
// Some lines cut a tunnel after 100 to 120 packets towards the server, and a download of that size may just pass. So
// the tunnel then has to outlast more packets than that (see transport/masque/h_flow_check.go, which does it for
// MASQUE).
//
// A tunnel that worked may be cut off later. When packets go out and none come in for a while, it is checked again.

const dataCheckDownload = 100 << 10 // small packets still pass on some connections that stall

// The addresses are asked at once, through the tunnel, by plain HTTP: a DNS lookup would be one more thing to
// fail. The first serves the download; any answer of the others counts too. Variables for the tests.
var (
	dataCheckTargets = []netip.AddrPort{
		netip.MustParseAddrPort("162.159.140.220:80"), // speed.cloudflare.com
		netip.MustParseAddrPort("1.1.1.1:80"),
		netip.MustParseAddrPort("8.8.8.8:53"),
	}
	dataCheckIdle  = 6 * time.Second // how long nothing may come in
	dataCheckStall = 3 * time.Second // the same once something came
	dataCheckMost  = 15 * time.Second
	dataCheckPoll  = 200 * time.Millisecond
	// the packets of outlasts, which go to an address for documentation: nobody answers them
	dataCheckPackets = 200
	dataCheckPause   = 2 * time.Millisecond
	dataCheckNobody  = netip.MustParseAddrPort("192.0.2.1:53")
	// dataCheckEndpoints is how many endpoints without data the scanner replaces, one after the other.
	dataCheckEndpoints = 6
	// raceAgainAfter is the wait after all tunnels failed, doubled each time up to raceAgainMost.
	raceAgainAfter = 5 * time.Second
	raceAgainMost  = 5 * time.Minute
)

// checkData downloads through inner, and then sees that inner outlasts more packets. It fails when nothing comes in,
// or when the download stalls.
func checkData(ctx context.Context, inner adapter.Outbound) error {
	if err := checkDownload(ctx, inner); err != nil {
		return err
	}
	return outlasts(ctx, inner, dataCheckPause)
}

// cutError is a tunnel that carried data and then stopped.
type cutError struct{ error }

func (e *cutError) Unwrap() error { return e.error }

// outlasts sends dataCheckPackets small packets through inner, and then wants a connection to one of the targets.
func outlasts(ctx context.Context, inner adapter.Outbound, pause time.Duration) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	packets, err := inner.DialContext(ctx, N.NetworkUDP, M.SocksaddrFromNetIP(dataCheckNobody))
	if err != nil {
		return ctx.Err() // it carries no UDP to there, which the download did not need
	}
	defer packets.Close()
	_ = packets.SetWriteDeadline(time.Now().Add(dataCheckIdle))
	ticker := time.NewTicker(pause)
	defer ticker.Stop()
	for range dataCheckPackets {
		_, _ = packets.Write(make([]byte, 32))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
	accepted := make(chan struct{}, len(dataCheckTargets))
	for _, target := range dataCheckTargets {
		go func() {
			if conn, err := inner.DialContext(ctx, N.NetworkTCP, M.SocksaddrFromNetIP(target)); err == nil {
				conn.Close()
				accepted <- struct{}{}
			}
		}()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-accepted:
		return nil
	case <-time.After(dataCheckStall):
		return &cutError{E.New("it was cut off within ", dataCheckPackets, " packets")}
	}
}

func checkDownload(ctx context.Context, inner adapter.Outbound) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		accepted    atomic.Int64 // connections the targets took
		downloading atomic.Bool  // the first target took its own
		received    atomic.Int64 // of the download
		done        = make(chan struct{})
	)
	for i, target := range dataCheckTargets {
		go func() {
			conn, err := inner.DialContext(ctx, N.NetworkTCP, M.SocksaddrFromNetIP(target))
			if err != nil {
				return
			}
			defer conn.Close()
			if i == 0 {
				downloading.Store(true)
			}
			accepted.Add(1)
			if i != 0 {
				return
			}
			stop := context.AfterFunc(ctx, func() { conn.Close() })
			defer stop()
			if download(ctx, conn, &received) {
				close(done)
			}
		}()
	}
	start := time.Now()
	last, lastAt := int64(0), start
	ticker := time.NewTicker(dataCheckPoll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-done: // however much it was
			return nil
		case now := <-ticker.C:
			if current := accepted.Load() + received.Load(); current != last {
				last, lastAt = current, now
			}
			idle := dataCheckIdle
			if last > 0 {
				idle = dataCheckStall
			}
			switch {
			case now.Sub(lastAt) < idle:
				if now.Sub(start) >= dataCheckMost {
					return nil // it is slow
				}
			case last == 0:
				return E.New("nothing came through it in ", dataCheckIdle)
			case downloading.Load():
				return &cutError{E.New("a download through it stalled after ", received.Load(), " bytes")}
			default: // the server of the download does not answer, the others do
				return nil
			}
		}
	}
}

// download asks for dataCheckDownload bytes and counts what comes; it reports whether an answer ended.
func download(ctx context.Context, conn io.ReadWriter, received *atomic.Int64) bool {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://speed.cloudflare.com/__down?bytes="+strconv.Itoa(dataCheckDownload), nil)
	if err != nil {
		return false
	}
	request.Close = true
	if request.Write(conn) != nil {
		return false
	}
	n, err := io.Copy(countTo{received}, conn)
	return n > 0 && (err == nil || n >= dataCheckDownload)
}

type countTo struct{ count *atomic.Int64 }

func (c countTo) Write(p []byte) (int, error) {
	c.count.Add(int64(len(p)))
	return len(p), nil
}

// withoutData are the endpoints and noises that answered the handshake on this network and carried nothing.
// The scanner goes by the handshake, so it would choose them again and again.
type withoutData struct {
	access    sync.Mutex
	endpoints []netip.AddrPort
	noises    map[string]bool
}

const withoutDataMost = 64

func (d *withoutData) add(endpoint netip.AddrPort, noise string) {
	d.access.Lock()
	defer d.access.Unlock()
	if len(d.endpoints) >= withoutDataMost {
		d.endpoints = d.endpoints[1:]
	}
	d.endpoints = append(d.endpoints, endpoint)
	if d.noises == nil {
		d.noises = make(map[string]bool)
	}
	d.noises[noise] = true
}

func (d *withoutData) clear() {
	d.access.Lock()
	defer d.access.Unlock()
	d.endpoints, d.noises = nil, nil
}

func (d *withoutData) exclude() []netip.AddrPort {
	d.access.Lock()
	defer d.access.Unlock()
	return slices.Clone(d.endpoints)
}

// last moves the noises that carried nothing behind the others.
func (d *withoutData) last(noises []string) []string {
	d.access.Lock()
	defer d.access.Unlock()
	slices.SortStableFunc(noises, func(a, b string) int {
		switch {
		case d.noises[a] == d.noises[b]:
			return 0
		case d.noises[a]:
			return 1
		}
		return -1
	})
	return noises
}

// tunnelUp reports whether inner finished its handshake (its CONNECT-IP, for MASQUE).
func tunnelUp(mode string, inner adapter.Outbound) bool {
	switch {
	case inner == nil:
		return false
	case mode == modeMASQUE:
		return adapter.IsReady(inner)
	}
	return handshakeFresh(inner)
}

// awaitTunnel waits until the tunnel in use is up, for wait at most (0 for as long as it takes); nil when it
// is not, or when the start ended.
func (w *WARPEndpoint) awaitTunnel(done <-chan struct{}, mode string, wait time.Duration) adapter.Outbound {
	var limit <-chan time.Time
	if wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		limit = timer.C
	}
	ticker := time.NewTicker(dataCheckPoll)
	defer ticker.Stop()
	for {
		if inner := w.currentEndpoint(); tunnelUp(mode, inner) {
			return inner
		}
		select {
		case <-done:
			return nil
		case <-w.ctx.Done():
			return nil
		case <-limit:
			return nil
		case <-ticker.C:
		}
	}
}

// blameless reports whether silence says nothing about the tunnel: the device or the network sleeps, or the
// detour is down.
func (w *WARPEndpoint) blameless() bool { return w.paused() || !w.detourReady() }

// confirmed ends the wait for data (see Status), unless another start took the place of session's: that one waits
// for data through its own tunnel, and the end of an old check made it ready without any.
func (w *WARPEndpoint) confirmed(session *warpSession) {
	w.publish(session.done, func() { w.unconfirmed.Store(false) })
}

// confirmEndpoint checks the endpoint the scanner chose for a start of one mode, and has it look for another
// while no data passes. When none of dataCheckEndpoints does, the last one stays, as before: the target of the
// check may be what is blocked.
func (w *WARPEndpoint) confirmEndpoint(session *warpSession, mode string) {
	defer w.confirmed(session)
	for range dataCheckEndpoints {
		inner := w.awaitTunnel(session.done, mode, 0)
		if inner == nil {
			return
		}
		err := w.checkInner(session.ctx, inner)
		if err == nil {
			w.withoutData.clear()
		}
		if err == nil || session.ctx.Err() != nil || w.blameless() {
			return
		}
		if inner != w.currentEndpoint() {
			continue // replaced meanwhile
		}
		if w.startRoaming(session, err) {
			continue
		}
		if !w.leaveEndpoint(session, err) {
			return
		}
	}
}

// leaveEndpoint counts the endpoint and the noise in use as failed and moves to another endpoint that answers.
func (w *WARPEndpoint) leaveEndpoint(session *warpSession, reason error) bool {
	w.mtx.Lock()
	failover := session.failover
	w.mtx.Unlock()
	if failover == nil {
		return false
	}
	failover.access.Lock()
	defer failover.access.Unlock()
	w.logger.WarnContext(w.ctx, "WARP: ", failover.current, " answers the handshake with noise ", noiseName(failover.currentNoise()), ", but ", reason, "; looking for another")
	w.endpointFailed(failover)
	results, err := w.search(session.ctx, failover, w.withoutData.exclude())
	if err != nil {
		w.logger.WarnContext(w.ctx, err, ", keeping ", failover.current)
		return false
	}
	best := results[0].AddrPort
	replaced, err := w.replaceInner(session.done, failover.config, best.Addr().String(), best.Port())
	if err != nil || !replaced {
		if err != nil {
			w.logger.ErrorContext(w.ctx, err)
		}
		return false
	}
	failover.current, failover.connectedAt, failover.recorded, failover.lastTx = best, time.Now(), true, 0
	return true
}

// endpointFailed takes back what the handshake earned the endpoint and the noise in use, on the network, and
// forgets them as the way that worked last.
func (w *WARPEndpoint) endpointFailed(failover *warpFailover) {
	if !failover.current.IsValid() {
		return
	}
	w.withoutData.add(failover.current, failover.currentNoise())
	now, network := time.Now(), failover.currentNetwork().Name
	if network != "" {
		failover.book.Failure(network, failover.current, now)
		failover.book.MethodFailure(network, warpscan.NoiseMethod(failover.currentNoise()), now)
	}
	if failover.store != nil {
		failover.store.ForgetWay(wayKey(w.activeMode()))
	}
	w.saveScores(failover)
}

// traffic is what a WireGuard or AmneziaWG device sent and received.
func traffic(inner adapter.Outbound) (sent, received uint64, known bool) {
	getter, isGetter := inner.(interface{ IpcGet() (string, error) })
	if !isGetter {
		return
	}
	status, err := getter.IpcGet()
	if err != nil {
		return
	}
	return ipcSum(status, "tx_bytes="), ipcSum(status, "rx_bytes="), true
}

// cutOff follows the tunnel in use for watchHealth: it reports whether much went out through it since the last
// look and next to nothing came in, which handshakes and keepalives do not count as, and no data passes now.
type cutOff struct {
	inner          adapter.Outbound
	sent, received uint64
}

const (
	cutOffSent     = 2 << 10
	cutOffReceived = 512
)

func (c *cutOff) check(ctx context.Context, w *WARPEndpoint) error {
	inner := w.currentEndpoint()
	sent, received, known := traffic(inner)
	same := inner == c.inner && sent >= c.sent && received >= c.received
	silent := same && sent-c.sent >= cutOffSent && received-c.received < cutOffReceived
	c.inner, c.sent, c.received = inner, sent, received
	if !known || !silent || w.blameless() {
		return nil
	}
	err := w.checkInner(ctx, inner)
	if ctx.Err() != nil || w.blameless() {
		return nil
	}
	return err
}
