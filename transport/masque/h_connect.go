package masque

import (
	"context"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/transport/masque/connectip"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/tls"
	aTLS "github.com/sagernet/sing/common/tls"
)

// HTTP versions of the tunnel (vhttp).
const (
	ModeHTTP3 = "h3"
	ModeHTTP2 = "h2"
	// ModeAuto tries HTTP/3 and falls back to HTTP/2: from some networks Cloudflare ignores QUIC
	// without an error, so HTTP/3 only stalls. Ported from Leadaxe/sing-box-lx SPEC 074 and 121.
	ModeAuto = "auto"
)

// autoFallbackDelay is how long HTTP/3 has before HTTP/2 starts too: a working HTTP/3
// handshake takes well under a second even through proxies.
var autoFallbackDelay = 3 * time.Second

// failoverAfter consecutive failed connects to an endpoint ask for another one.
const failoverAfter = 2

// connectTunnel is ConnectTunnel; tests replace it.
var connectTunnel = ConnectTunnel

// autoMemoryWindows is how long an HTTP/2 win is remembered, one step further on each HTTP/2 win
// in a row: a passing HTTP/3 failure (Cloudflare refuses some connects right after a key is
// enrolled) must not park the tunnel on HTTP/2 for good.
var autoMemoryWindows = []time.Duration{time.Second, 10 * time.Second, 30 * time.Second, 5 * time.Minute, 10 * time.Minute}

type connection struct {
	udpConn net.PacketConn
	tr      *http3.Transport
	ipConn  *connectip.Conn
	http2   bool
	// cancel ends the context the connection was made with: a detour's connection may live on it
	cancel context.CancelFunc
	// endpoint is the server the connection was made to
	endpoint net.Addr
	// checked is how long the data check took, which says nothing about the endpoint's distance
	checked time.Duration
	stall   *stallWatch // nil when off, see h_stall.go
	path    *pathWidth  // nil over HTTP/2, see h_narrow_path.go
}

func (c *connection) close() {
	if c.ipConn != nil {
		c.ipConn.Close()
	}
	if c.udpConn != nil {
		c.udpConn.Close()
	}
	if c.tr != nil {
		c.tr.Close()
	}
	if c.cancel != nil {
		c.cancel()
	}
}

func (e *Tunnel) mode() string {
	switch e.options.Mode {
	case ModeHTTP2, ModeHTTP3, ModeAuto:
		return e.options.Mode
	}
	if e.options.UseHTTP2 {
		return ModeHTTP2
	}
	return ModeHTTP3
}

// connectLeg opens one tunnel over HTTP/3 or HTTP/2 to the current endpoint of that version.
func (e *Tunnel) connectLeg(ctx context.Context, http2 bool) (*connection, net.Addr, error) {
	e.endpointAccess.Lock()
	endpoint := e.options.Endpoint
	if http2 && e.options.H2Endpoint != nil {
		endpoint = e.options.H2Endpoint
	}
	tlsConfigFor := e.options.TLSConfigFor
	e.endpointAccess.Unlock()
	tlsConfig := e.options.TLSConfig
	if tlsConfigFor != nil {
		tlsConfig = tlsConfigFor(http2)
	}
	connectURI := e.options.ConnectURI
	if connectURI == "" {
		connectURI = DefaultConnectURI
	}
	quicConfig := DefaultQuicConfig(e.options.UDPKeepalivePeriod, e.options.UDPInitialPacketSize)
	var (
		udpConn net.PacketConn
		tr      *http3.Transport
		ipConn  *connectip.Conn
		rsp     *http.Response
		err     error
	)
	var path *pathWidth
	if !http2 {
		path = &pathWidth{}
		ctx = e.connectionIDContext(context.WithValue(ctx, pathWidthKey{}, path))
	}
	if !http2 && e.options.Handoff.Enabled() { // the handshake abroad, then this line (h_handoff.go)
		udpConn, tr, ipConn, rsp, err = e.connectHandoff(ctx, tlsConfig, quicConfig, connectURI, endpoint)
	} else {
		udpConn, tr, ipConn, rsp, err = connectTunnel(ctx, e.legDialer(http2), tlsConfig, quicConfig, connectURI, endpoint, http2)
	}
	conn := &connection{udpConn: udpConn, tr: tr, ipConn: ipConn, http2: http2, endpoint: endpoint, stall: e.newStallWatch(), path: path}
	if err != nil {
		conn.close()
		return nil, endpoint, err
	}
	if rsp.StatusCode != http.StatusOK {
		conn.close()
		return nil, endpoint, &StatusError{Status: rsp.StatusCode, Text: rsp.Status}
	}
	if e.options.DataCheck.Enabled { // packets must flow, not only CONNECT-IP succeed (h_data_check.go)
		var closeOnce sync.Once
		closeConn := func() { closeOnce.Do(conn.close) }
		start := time.Now()
		err = checkData(e, ctx, conn.ipConn, closeConn)
		if err == nil && e.options.DataCheck.Download > 0 { // nor only small packets (h_download_check.go)
			err = checkDownload(e, ctx, conn.ipConn, closeConn)
		}
		if err != nil {
			closeConn()
			return nil, endpoint, err
		}
		conn.checked = time.Since(start)
	}
	return conn, endpoint, nil
}

// connect opens a tunnel in the configured mode and reports the outcome of each endpoint. It ends
// with ctx, the attempt's (see h_connection.go).
func (e *Tunnel) connect(ctx context.Context) (*connection, error) {
	switch e.mode() {
	case ModeHTTP2:
		return e.connectReported(ctx, true)
	case ModeAuto:
		return e.connectAuto(ctx)
	default:
		return e.connectReported(ctx, false)
	}
}

func (e *Tunnel) connectReported(ctx context.Context, http2 bool) (*connection, error) {
	conn, endpoint, elapsed, err := e.connectLegRetrying(ctx, http2) // a server without MASQUE is tried again at once
	e.report(ctx, endpoint, http2, elapsed, err)
	return conn, err
}

type legResult struct {
	http2    bool
	conn     *connection
	endpoint net.Addr
	elapsed  time.Duration
	err      error
}

// connectAuto starts HTTP/3, and HTTP/2 after autoFallbackDelay or as soon as HTTP/3 fails;
// the first leg to connect wins. A late success of the other leg is closed. An HTTP/2 win is
// remembered for the next connects for a while (see autoMemoryWindows).
func (e *Tunnel) connectAuto(attemptCtx context.Context) (*connection, error) {
	if e.rememberedHTTP2() {
		conn, err := e.connectReported(attemptCtx, true)
		if err == nil {
			return conn, nil
		}
		if attemptCtx.Err() != nil { // given up: HTTP/2 did not fail
			return nil, attemptCtx.Err()
		}
		e.autoAccess.Lock()
		e.http2Until = time.Time{}
		e.autoAccess.Unlock()
		e.logger.InfoContext(e.ctx, "MASQUE: remembered HTTP/2 failed, trying HTTP/3 first again: ", err)
	}
	ctx, cancel := context.WithCancel(attemptCtx)
	defer cancel()
	results := make(chan legResult, 2)
	startLeg := func(http2 bool) {
		go func() {
			conn, endpoint, elapsed, err := e.connectLegRetrying(ctx, http2)
			results <- legResult{http2, conn, endpoint, elapsed, err}
		}()
	}
	startLeg(false)
	timer := time.NewTimer(autoFallbackDelay)
	defer timer.Stop()
	started, pending := 1, 1
	var errs []error
	for {
		select {
		case <-attemptCtx.Done():
			go drainLegs(results, pending)
			return nil, attemptCtx.Err()
		case <-timer.C:
			if started == 1 {
				e.logger.InfoContext(e.ctx, "MASQUE: no HTTP/3 connection after ", autoFallbackDelay, ", trying HTTP/2")
				startLeg(true)
				started++
				pending++
			}
		case result := <-results:
			pending--
			if result.err != nil {
				errs = append(errs, result.err)
				e.report(attemptCtx, result.endpoint, result.http2, result.elapsed, result.err)
				if started == 1 {
					startLeg(true)
					started++
					pending++
					continue
				}
				if pending == 0 {
					return nil, E.Errors(errs...)
				}
				continue
			}
			e.report(attemptCtx, result.endpoint, result.http2, result.elapsed, nil)
			e.rememberWinner(result.http2)
			go drainLegs(results, pending)
			return result.conn, nil
		}
	}
}

// drainLegs closes the late successes of legs that lost.
func drainLegs(results chan legResult, pending int) {
	for ; pending > 0; pending-- {
		if result := <-results; result.conn != nil {
			result.conn.close()
		}
	}
}

func (e *Tunnel) rememberedHTTP2() bool {
	e.autoAccess.Lock()
	defer e.autoAccess.Unlock()
	return time.Now().Before(e.http2Until)
}

func (e *Tunnel) rememberWinner(http2 bool) {
	e.autoAccess.Lock()
	defer e.autoAccess.Unlock()
	if !http2 {
		e.http2Step = 0
		e.http2Until = time.Time{}
		return
	}
	window := autoMemoryWindows[min(e.http2Step, len(autoMemoryWindows)-1)]
	e.http2Until = time.Now().Add(window)
	e.http2Step++
	e.logger.InfoContext(e.ctx, "MASQUE: using HTTP/2, trying HTTP/3 again after ", window)
}

// report passes the outcome of a connect to the endpoint's owner (scores), and after
// failoverAfter failures in a row asks it for another endpoint.
func (e *Tunnel) report(ctx context.Context, endpoint net.Addr, http2 bool, elapsed time.Duration, err error) {
	if endpoint == nil || err != nil && ctx.Err() != nil { // given up (a close, a network change): not the endpoint's fault
		return
	}
	e.endpointAccess.Lock()
	onConnected, onRejected := e.options.OnConnected, e.options.OnRejected
	if err == nil {
		e.failures[http2] = 0
		e.endpointAccess.Unlock()
		if onConnected != nil {
			onConnected(endpoint, http2, elapsed)
		}
		return
	}
	if onRejected != nil && IsRejected(err) { // the device, not the endpoint, is the problem
		e.endpointAccess.Unlock()
		onRejected(err)
		return
	}
	e.failures[http2]++
	failed := e.failures[http2] >= failoverAfter
	if failed {
		e.failures[http2] = 0
	}
	e.endpointAccess.Unlock()
	if failed {
		e.switchEndpoint(ctx, endpoint, http2)
	}
}

// SetOnRejected sets the callback for a connect the server refused because of the device (see
// TunnelOptions) before the tunnel starts.
func (e *Tunnel) SetOnRejected(onRejected func(err error)) {
	e.endpointAccess.Lock()
	defer e.endpointAccess.Unlock()
	e.options.OnRejected = onRejected
}

// SetFailover sets the endpoint callbacks (see TunnelOptions) before the tunnel starts.
func (e *Tunnel) SetFailover(onConnected func(endpoint net.Addr, http2 bool, elapsed time.Duration), nextEndpoint func(failed net.Addr, http2 bool) net.Addr) {
	e.endpointAccess.Lock()
	defer e.endpointAccess.Unlock()
	e.options.OnConnected = onConnected
	e.options.NextEndpoint = nextEndpoint
}

// SetTLSConfigFor sets TLSConfigFor (see TunnelOptions) before the tunnel starts. //H
func (e *Tunnel) SetTLSConfigFor(tlsConfigFor func(http2 bool) tls.Config) {
	e.endpointAccess.Lock()
	defer e.endpointAccess.Unlock()
	e.options.TLSConfigFor = tlsConfigFor
}

// withoutECH is a copy of config that offers no ECH config. The config itself is shared by the
// dials that run at once, so it is never changed.
func withoutECH(config aTLS.Config) aTLS.Config {
	config = config.Clone()
	if capable, ok := config.(interface{ SetECHConfigList([]byte) }); ok {
		capable.SetECHConfigList(nil)
	}
	return config
}
