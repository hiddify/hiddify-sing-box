package route

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// A TCP connection from an app to an IPv6 address goes through the TUN's own handshake at once,
// before the proxy has tried the destination. When the proxy's exit has no IPv6, the proxy then
// closes the stream, and the app sees a connection that opened and died: Chrome shows
// ERR_CONNECTION_CLOSED and never tries the IPv4 address (hiddify-app #2307, #2420). A reset at
// that point is no better, since an app falls back only when the connect itself fails.
//
// So the router carries such a connection itself (route option ipv6_fallback): it dials the
// IPv6 address as asked, lets the app's first bytes go, and watches for the destination's first
// byte. If the proxy gives nothing, the same proxy is dialed again with the domain the app named
// (sniffed from its client hello or request, the proxy resolving it as it can), the bytes the app
// sent are replayed, and the connection goes on. The app never sees the failure. Each outcome
// teaches the outbound's IPv6 (adapter.IPv6Capability): once an outbound is known to have no
// IPv6, the DNS rule ipv6_by_outbound hands the apps no AAAA answers for it and the route rule
// ipv6_unavailable_via refuses its IPv6 connections before the handshake, so the apps go IPv4
// on their own; the route rule refuses them as well while the outbound is not yet known to carry
// IPv6 (hiddify-app #2861), so what reaches this carry-over is mostly a connection that a sniffed
// domain sent through the proxy. An outbound found carrying IPv6 is left alone.

// hIPv6FirstByteTimeout bounds the wait for the destination's first byte over IPv6. An exit
// with no IPv6 route fails at once and the proxy closes the stream; an exit whose IPv6 route
// leads nowhere lets the connection hang until its kernel gives up, and the app with it, so a
// destination silent for this long is carried over IPv4 as well, if what the app sent is safe to
// send twice (hSafeToRepeat): the destination may only be slow, and have the request. Else, and
// when IPv4 is silent too, the wait goes on as for any other connection.
var hIPv6FirstByteTimeout = 10 * time.Second

// hIPv6ReplayLimit bounds what the app may send before the destination's first byte and still
// be replayed over IPv4: a TLS client hello, an HTTP request, many times over. Past it the
// connection goes on as it is.
const hIPv6ReplayLimit = 64 * 1024

// hIPv6FallbackApplies says whether a TCP connection goes through hNewIPv6Connection: one to an
// IPv6 address the app chose (a domain is the outbound's to resolve, and a resolved address list
// has its own fallback), with nothing else rewriting its stream.
func hIPv6FallbackApplies(metadata *adapter.InboundContext) bool {
	return metadata.Network == N.NetworkTCP &&
		metadata.Destination.IsIPv6() &&
		len(metadata.DestinationAddresses) == 0 &&
		metadata.TLSFragment == "" && metadata.TLSSpoof == ""
}

// hSetIPv6Fallback turns the carry-over on in the connection manager, where every connection
// to an outbound arrives: from the router, and from the groups that route connections themselves.
func hSetIPv6Fallback(connection adapter.ConnectionManager, enabled bool) {
	if manager, isManager := connection.(*ConnectionManager); isManager {
		manager.hIPv6Fallback = enabled
	}
}

// hNewIPv6Connection is NewConnection for a connection to an IPv6 address, with the carry-over
// described above. capability, when there is one, learns from the outcome.
func (m *ConnectionManager) hNewIPv6Connection(ctx context.Context, dialer N.Dialer, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc, capability adapter.IPv6Capability) {
	ctx = adapter.WithContext(ctx, &metadata)
	destination := metadata.Destination
	var fallback M.Socksaddr
	if metadata.Domain != "" {
		fallback = M.Socksaddr{Fqdn: metadata.Domain, Port: destination.Port}
	}
	observe := func(carried bool) {
		if capability == nil {
			return
		}
		tag := metadata.GetRealOutbound()
		if tag == "" {
			tag = metadata.RouteOutbound
		}
		if tag != "" {
			capability.ObserveIPv6(tag, carried)
		}
	}
	// An outbound known not to carry IPv6 (verified at its URL test, declared by its link, or
	// taught by earlier connections) is not asked again: the connection goes straight over the
	// domain. One known to carry it is watched like the rest, which costs no traffic, so an exit
	// that loses IPv6 is noticed from its connections and they are carried over anyway.
	if capability != nil && metadata.RouteOutbound != "" {
		if supported, known := capability.OutboundIPv6(metadata.RouteOutbound); known && !supported && fallback.IsValid() {
			m.logger.DebugContext(ctx, "IPv6 destination ", destination, " through an outbound without IPv6, carried over ", fallback)
			remote, err := dialer.DialContext(ctx, N.NetworkTCP, fallback)
			if err != nil {
				m.hObserveDial(dialer, &metadata, err)
				m.hFailBeforeCopy(ctx, conn, nil, onClose, E.Cause(err, "open connection to ", fallback, hDialerString(dialer, &metadata)))
				return
			}
			m.hCopyBothWays(ctx, conn, remote, onClose, dialer, &metadata)
			return
		}
	}
	remote, err := dialer.DialContext(ctx, N.NetworkTCP, destination)
	if err != nil {
		// the outbound itself could not open it: a proxy that reports its connects (SOCKS, HTTP,
		// Hysteria2, WireGuard) said so, or direct has no route
		if !fallback.IsValid() {
			m.hObserveDial(dialer, &metadata, err)
			m.hFailBeforeCopy(ctx, conn, nil, onClose, E.Cause(err, "open connection to ", destination, hDialerString(dialer, &metadata)))
			return
		}
		m.logger.InfoContext(ctx, "IPv6 destination ", destination, " could not be opened (", err, "), carrying it over ", fallback)
		remote, err = dialer.DialContext(ctx, N.NetworkTCP, fallback)
		if err != nil {
			m.hObserveDial(dialer, &metadata, err)
			m.hFailBeforeCopy(ctx, conn, nil, onClose, E.Cause(err, "open connection to ", fallback, hDialerString(dialer, &metadata)))
			return
		}
		observe(false)
		m.hCopyBothWays(ctx, conn, remote, onClose, dialer, &metadata)
		return
	}
	if !fallback.IsValid() {
		// nothing to carry it over with: the connection goes on as it would have
		m.hCopyBothWays(ctx, conn, remote, onClose, dialer, &metadata)
		return
	}
	if err = N.ReportConnHandshakeSuccess(conn, remote); err != nil {
		m.hFailBeforeCopy(ctx, conn, remote, onClose, E.Cause(err, "report handshake success"))
		return
	}
	swapper := newHIPv6Swapper(remote, hIPv6ReplayLimit)
	// the request header goes now, on its own, so the exit tries the destination even for an
	// app that waits for the server to speak first; the app's bytes follow through the copy
	if N.NeedHandshakeForWrite(remote) {
		if _, err = swapper.Write(nil); err != nil {
			m.hFailBeforeCopy(ctx, conn, remote, onClose, E.Cause(err, "write request to ", destination))
			return
		}
	}
	relay := m.hNewRelay(conn, swapper, onClose)
	go m.connectionCopy(ctx, conn, relay.remote, false, relay)

	// answered passes the first bytes to the app and goes on with the copy, or ends the connection
	// when there are none.
	answered := func(answer hFirstRead, noAnswer error) {
		switch {
		case len(answer.data) > 0:
			m.hObserveDial(dialer, &metadata, nil)
			swapper.settle()
			m.hStartDownload(ctx, conn, relay.remote, answer.data, relay)
		case swapper.appEnded():
			// The app ended its side (a FIN or a reset) before any answer: a browser dropping the
			// IPv6 leg of its Happy Eyeballs race once IPv4 won, or a preconnect it no longer needs.
			// Nobody waits for a carry-over, and the exit's IPv6 was never put to the test, so
			// nothing is learned (hiddify-app #2861: such connections taught "no IPv6" about an exit
			// that carried it).
			m.logger.DebugContext(ctx, "IPv6 destination ", destination, ": the app closed before any answer")
			hEndQuietly(relay)
		default:
			if swapper.spoke() { // the app waited for an answer the outbound never gave
				m.hObserveDial(dialer, &metadata, hNoAnswerCause(answer.err))
			}
			m.hFailAfterCopy(ctx, relay, noAnswer)
		}
	}
	// stillSilent is told that no answer came in time and the wait goes on.
	stillSilent := func() {
		if swapper.spoke() && !swapper.appEnded() {
			m.hObserveDial(dialer, &metadata, hErrNoFirstByte)
		}
	}
	reading := swapper.readFirst()
	first, inTime := hAwait(reading, hIPv6FirstByteTimeout)
	if inTime && len(first.data) > 0 {
		observe(true)
		answered(first, nil)
		return
	}
	noAnswer := func(readErr error) error {
		return E.Cause(hNoAnswerCause(readErr), "IPv6 destination ", destination, " gave nothing", hDialerString(dialer, &metadata))
	}
	// what the app says before anything answers may be too much to say again
	if inTime && (swapper.overflowed() || swapper.appEnded()) {
		answered(first, noAnswer(first.err))
		return
	}
	// waitOn leaves the connection as it is, however long the destination takes
	waitOn := func() {
		stillSilent()
		swapper.settle()
		first = <-reading
		if len(first.data) > 0 {
			observe(true)
		}
		answered(first, noAnswer(first.err))
	}
	if !inTime && !swapper.repeatable() {
		waitOn()
		return
	}
	cause := first.err
	if !inTime {
		cause = hErrNoFirstByte
	}
	m.logger.InfoContext(ctx, "IPv6 destination ", destination, " gave nothing (", cause, "), carrying it over ", fallback)
	next, err := dialer.DialContext(ctx, N.NetworkTCP, fallback)
	if err != nil {
		if !inTime { // the IPv6 connection is still there
			waitOn()
			return
		}
		m.hObserveDial(dialer, &metadata, err)
		m.hFailAfterCopy(ctx, relay, E.Cause(err, "open connection to ", fallback, hDialerString(dialer, &metadata)))
		return
	}
	if len(reading) > 0 { // it answered, or ended, while the other one was dialed
		if first = <-reading; len(first.data) > 0 {
			next.Close()
			observe(true)
			answered(first, nil)
			return
		}
		inTime = true
	}
	tested := inTime || swapper.saidHello() // a hello is answered at once; the answer to a request may take its time
	if !swapper.leaveTarget(!inTime) {
		next.Close()
		waitOn() // the app said more meanwhile
		return
	}
	if err = swapper.swap(next); err != nil {
		m.hFailAfterCopy(ctx, relay, E.Cause(err, "replay to ", fallback))
		return
	}
	reading = swapper.readFirst()
	second, secondInTime := hAwait(reading, hIPv6FirstByteTimeout)
	if !secondInTime {
		stillSilent()
		second = <-reading
	} else if len(second.data) > 0 && tested {
		// IPv4 answered where IPv6 got nothing: that is the exit, not the destination
		observe(false)
	}
	// without an answer, the destination answers over neither family: nothing about IPv6 to learn
	answered(second, E.Cause(hNoAnswerCause(second.err), "destination ", fallback, " gave nothing over IPv4 either", hDialerString(dialer, &metadata)))
}

// hErrNoFirstByte: the destination sent nothing within hIPv6FirstByteTimeout.
var hErrNoFirstByte = E.New("no answer within ", hIPv6FirstByteTimeout)

// hSafeToRepeat says whether sent, all the app said so far, may be said again to a destination
// that perhaps got it already: nothing, a TLS client hello (nothing happens before the server
// answered it, and what a client sends along with it, early data, is replayable by its design),
// or one HTTP request that only asks (RFC 9110, 9.2.1). Anything else, such as an order sent with
// POST, could be done twice.
func hSafeToRepeat(sent []byte) bool {
	if len(sent) == 0 || hIsClientHello(sent) {
		return true
	}
	method, _, _ := bytes.Cut(sent, []byte(" "))
	switch string(method) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		_, body, _ := bytes.Cut(sent, []byte("\r\n\r\n"))
		return len(body) == 0
	}
	return false
}

// hCopyBothWays is NewConnection from a dialed connection on: the standard copy in both
// directions, without the splice and the TLS tricks (hIPv6FallbackApplies left those out),
// the dial observer hearing whether the destination answered through dialer.
func (m *ConnectionManager) hCopyBothWays(ctx context.Context, conn net.Conn, remote net.Conn, onClose N.CloseHandlerFunc, dialer N.Dialer, metadata *adapter.InboundContext) {
	remote, answer := m.hWatchAnswer(dialer, metadata, remote)
	if err := N.ReportConnHandshakeSuccess(conn, remote); err != nil {
		m.hFailBeforeCopy(ctx, conn, remote, onClose, E.Cause(err, "report handshake success"))
		return
	}
	if N.NeedHandshakeForWrite(remote) {
		if _, err := remote.Write(nil); err != nil {
			m.hFailBeforeCopy(ctx, conn, remote, onClose, E.Cause(err, "write request"))
			return
		}
	}
	relay := m.hNewRelay(conn, remote, onClose)
	remote = relay.remote
	go m.hUploadCopy(ctx, conn, remote, answer, relay)
	go m.hDownloadCopy(ctx, remote, conn, answer, relay)
}

// hStartDownload starts the copy from the destination to the app, first bytes first.
func (m *ConnectionManager) hStartDownload(ctx context.Context, conn net.Conn, remote net.Conn, first []byte, relay *hRelay) {
	var source net.Conn = remote
	if len(first) > 0 {
		buffer := buf.NewSize(len(first))
		common.Must1(buffer.Write(first))
		source = bufio.NewCachedConn(remote, buffer)
	}
	go func() {
		m.finishConnectionCopy(ctx, m.hCopyToApp(conn, source), true, relay)
	}()
}

// hFailBeforeCopy ends a connection that failed before any copy started: the inbound hears of
// the failed handshake, as in NewConnection.
func (m *ConnectionManager) hFailBeforeCopy(ctx context.Context, conn net.Conn, remote net.Conn, onClose N.CloseHandlerFunc, err error) {
	m.logger.ErrorContext(ctx, err)
	if remote != nil {
		remote.Close()
	}
	N.CloseOnHandshakeFailure(conn, onClose, err)
}

// hFailAfterCopy ends a connection whose upload copy is running: the relay reports to onClose
// once that has ended too.
func (m *ConnectionManager) hFailAfterCopy(ctx context.Context, relay *hRelay, err error) {
	m.logger.ErrorContext(ctx, err)
	relay.Finish(true, err)
}

// hEndQuietly ends a connection the app itself gave up, upload copy running: no error to report.
func hEndQuietly(relay *hRelay) {
	relay.Close(nil)
	relay.Finish(true, nil)
}

func hDialerString(dialer N.Dialer, metadata *adapter.InboundContext) string {
	outbound, isOutbound := dialer.(adapter.Outbound)
	if !isOutbound {
		return ""
	}
	s := " using outbound/" + outbound.Type() + "[" + outbound.Tag() + "]"
	if real := metadata.GetRealOutbound(); real != "" && real != outbound.Tag() {
		s += "[" + real + "]"
	}
	return s
}

func hIsClientHello(sent []byte) bool {
	return len(sent) > 5 && sent[0] == 0x16 && sent[5] == 1
}

// hIPv6Swapper is the connection to the destination as the upload copy sees it: it records what
// the app sends until the destination's first byte, so the same bytes can be said again to the
// replacement the carry-over dials, and swallows a write the dying first connection refuses,
// since the replay will carry it.
type hIPv6Swapper struct {
	// writing is held over a write to target, and over the replay. Such a write can take as long as
	// the destination likes, so nothing but the next write waits for it.
	writing sync.Mutex

	mu          sync.Mutex // of what follows, never held over a read or a write
	target      net.Conn
	record      []byte
	recording   bool
	said        bool // the app sent something
	overflow    bool
	closedWrite bool
	ended       bool // the upload copy closed or half-closed it: the app ended its side
	closed      bool
	targetDead  bool
	limit       int
}

func newHIPv6Swapper(target net.Conn, limit int) *hIPv6Swapper {
	return &hIPv6Swapper{target: target, recording: true, limit: limit}
}

func (s *hIPv6Swapper) Write(b []byte) (int, error) {
	s.writing.Lock()
	defer s.writing.Unlock()
	s.mu.Lock()
	s.said = s.said || len(b) > 0
	if s.recording {
		if len(s.record)+len(b) <= s.limit {
			s.record = append(s.record, b...)
		} else {
			s.overflow = true
			s.recording = false
			s.record = nil
		}
	}
	target := s.target
	swallow := s.targetDead && s.recording
	s.mu.Unlock()
	if swallow {
		return len(b), nil // the replay carries it
	}
	n, err := target.Write(b)
	if err != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.recording && !s.closed {
			s.targetDead = true
			return len(b), nil
		}
	}
	return n, err
}

func (s *hIPv6Swapper) Read(b []byte) (int, error) {
	return s.current().Read(b)
}

// hFirstRead is the end of the wait for a destination's first bytes.
type hFirstRead struct {
	data []byte
	err  error
}

// readFirst reads the destination's first bytes, and gives them when they come. The read ends with
// the connection it is on, which leaveTarget and Close close.
func (s *hIPv6Swapper) readFirst() <-chan hFirstRead {
	target := s.current()
	result := make(chan hFirstRead, 1)
	go func() {
		buffer := make([]byte, 16*1024)
		n, err := target.Read(buffer)
		result <- hFirstRead{buffer[:n], err}
	}()
	return result
}

// hAwait waits for the first bytes at most timeout, and says whether the wait ended before.
func hAwait(reading <-chan hFirstRead, timeout time.Duration) (hFirstRead, bool) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case result := <-reading:
		return result, true
	case <-timer.C:
		return hFirstRead{}, false
	}
}

func (s *hIPv6Swapper) repeatableLocked() bool {
	return s.recording && !s.ended && hSafeToRepeat(s.record)
}

// repeatable says whether what the app sent may go to another connection while this one stands.
func (s *hIPv6Swapper) repeatable() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.repeatableLocked()
}

// leaveTarget closes the connection to the destination, and from here on what the app says is only
// recorded, for swap. standing: it may have got what the app said, so it is only left, and true
// returned, when that may be said twice.
func (s *hIPv6Swapper) leaveTarget(standing bool) bool {
	s.mu.Lock()
	if standing && !s.repeatableLocked() {
		s.mu.Unlock()
		return false
	}
	s.targetDead = true
	target := s.target
	s.mu.Unlock()
	target.Close() // also ends a write that waits on it
	return true
}

// swap puts next in the place of the connection that leaveTarget left: what the app sent so far is
// said again to it, then the upload copy goes on into it.
func (s *hIPv6Swapper) swap(next net.Conn) error {
	s.writing.Lock()
	defer s.writing.Unlock()
	s.mu.Lock()
	record, closedWrite := s.record, s.closedWrite
	if s.closed || !s.recording {
		s.mu.Unlock()
		next.Close()
		return net.ErrClosed
	}
	s.target = next // from here on, Close ends the replay too
	s.targetDead = false
	s.mu.Unlock()
	if len(record) > 0 || N.NeedHandshakeForWrite(next) {
		if _, err := next.Write(record); err != nil {
			return err // the relay closes next
		}
	}
	if closedWrite {
		return hCloseWrite(next)
	}
	return nil
}

func hCloseWrite(conn net.Conn) error {
	if closer, isCloser := conn.(N.WriteCloser); isCloser {
		return closer.CloseWrite()
	}
	return conn.Close()
}

// settle ends the recording: the destination answered, there is nothing to say again.
func (s *hIPv6Swapper) settle() {
	s.mu.Lock()
	s.recording = false
	s.record = nil
	s.mu.Unlock()
}

// appEnded says whether the app ended its side: until the carry-over decides, only the upload
// copy closes the swapper, when the app sent its FIN or reset.
func (s *hIPv6Swapper) appEnded() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ended
}

func (s *hIPv6Swapper) overflowed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.overflow
}

// CloseWrite comes from the upload copy, after its last write.
func (s *hIPv6Swapper) CloseWrite() error {
	s.mu.Lock()
	s.ended = true
	s.mu.Unlock()
	s.writing.Lock() // a replay under way comes first
	defer s.writing.Unlock()
	s.mu.Lock()
	s.closedWrite = true
	target := s.target
	s.mu.Unlock()
	return hCloseWrite(target)
}

func (s *hIPv6Swapper) Close() error {
	s.mu.Lock()
	s.ended = true
	s.closed = true
	target := s.target
	s.mu.Unlock()
	return target.Close()
}

func (s *hIPv6Swapper) LocalAddr() net.Addr  { return s.current().LocalAddr() }
func (s *hIPv6Swapper) RemoteAddr() net.Addr { return s.current().RemoteAddr() }
func (s *hIPv6Swapper) SetDeadline(t time.Time) error {
	return s.current().SetDeadline(t)
}
func (s *hIPv6Swapper) SetReadDeadline(t time.Time) error  { return s.current().SetReadDeadline(t) }
func (s *hIPv6Swapper) SetWriteDeadline(t time.Time) error { return s.current().SetWriteDeadline(t) }

func (s *hIPv6Swapper) current() net.Conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.target
}

// NotifyClose is asked by the relay when the destination ended its side, so nothing is swapped any more.
func (s *hIPv6Swapper) NotifyClose(callback func()) {
	N.NotifyClose(s.current(), callback)
}

var (
	_ N.WriteCloser   = (*hIPv6Swapper)(nil)
	_ N.CloseNotifier = (*hIPv6Swapper)(nil)
)

// spoke says whether the app sent anything before the destination's first byte.
func (s *hIPv6Swapper) spoke() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.said
}

func (s *hIPv6Swapper) saidHello() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return hIsClientHello(s.record)
}

// hNoAnswerCause is the failure of a connection the destination never answered: readErr, the end
// of the wait for its first byte, or hErrNoAnswer when the outbound ended it cleanly.
func hNoAnswerCause(readErr error) error {
	if readErr == nil {
		return hErrNoAnswer
	}
	return readErr
}
