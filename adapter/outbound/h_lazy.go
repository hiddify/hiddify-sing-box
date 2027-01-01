package outbound

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// A lazy outbound ("lazy": true) is in the box under its tag from the start, in the groups and
// in the monitoring like any other, but it is only its options: the real outbound is created
// when a connection or a test first goes through it, and closed again when nothing has used it
// for lazyLinger. Nothing in the config changes for that, so there is no reload: a profile of
// hundreds of proxies runs the few in use.
//
// What uses it is counted: every connection it dialed until that connection closes, and every
// Acquire until its release. The real outbound is never closed under a connection.

// lazyLinger is how long the real outbound stays after its last connection closed: the next
// connection of the same browsing finds it, with whatever session it keeps (QUIC, a multiplex).
// A connection that closes while something else still holds the outbound leaves no such wait, so
// a URL test, which holds it over its connections (Acquire), frees it when it ends: testing a
// whole profile keeps as many loaded as are tested at once.
var lazyLinger = 30 * time.Second

// lazyRetry is how long a real outbound that could not be created is not tried again: its options
// are the same, and so is the error, at every connection in between.
var lazyRetry = 30 * time.Second

// lazyLogin is how long, at most, the real outbound stays for a login that goes on after the user
// answered its server.
var lazyLogin = 2 * time.Minute

func RegisterLazy(registry *Registry) {
	Register[option.HLazyOptions](registry, C.TypeHLazy, NewLazy)
}

// A lazy endpoint (an endpoint with "lazy": true, a client: WireGuard, OpenVPN, ...) is the same
// stand-in in the endpoint manager: it keeps the endpoint's options and creates the real endpoint,
// with its tunnel, when a connection or a test first goes through it. While it rests it is only an
// outbound by its tag: no tunnel, no packets routed to it, no preferred routes.

var (
	_ adapter.LazyOutbound            = (*Lazy)(nil)
	_ adapter.Lifecycle               = (*Lazy)(nil)
	_ adapter.InterfaceUpdateListener = (*Lazy)(nil)
	_ adapter.StatusErrorer           = (*Lazy)(nil)
	_ adapter.OutboundWithMultiplex   = (*Lazy)(nil)
	_ adapter.Endpoint                = (*LazyEndpoint)(nil)
	_ adapter.HeldLazy                = (*Lazy)(nil)
	_ adapter.AuthForwarder           = (*Lazy)(nil)
)

type Lazy struct {
	ctx          context.Context
	router       adapter.Router
	logger       log.ContextLogger
	kind         string // "outbound" or "endpoint": what the real one is
	create       func(options any) (adapter.Outbound, error)
	heldOptions  any // what a hold before the start creates the real one from
	tag          string
	typ          string
	options      any
	dependencies []string

	loadAccess sync.Mutex // one load or unload at a time
	access     sync.Mutex
	parent     *adapter.Scope // the lazy outbound was started in it; nil before
	inner      adapter.Outbound
	scope      *adapter.Scope // inner's
	network    []string       // inner's, once it was created
	users      int            // everything that holds it: connections, dials under way, tests
	conns      int            // of users, the connections that are open, and the holds
	holds      int            // of conns, the holds (Hold)
	pending    bool           // inner was created by a hold before the box started: it starts with the stand-in
	idleAt     time.Time      // inner stays until then
	loginUntil time.Time      // the user answered its server: inner stays while it signs in, at most until then
	unwanted   bool           // Unload was called, and nothing was dialed since
	timer      *time.Timer
	failure    error // why inner could not be created the last time
	failedAt   time.Time
	closed     bool
	loads      int
}

func NewLazy(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.HLazyOptions) (adapter.Outbound, error) {
	registry := service.FromContext[adapter.OutboundRegistry](ctx)
	if registry == nil {
		return nil, E.New("missing outbound registry in context")
	}
	if options.Type == "" || options.Type == C.TypeHLazy {
		return nil, E.New("lazy outbound: missing type")
	}
	option.MigrateTLSFragment(options.Options) // as the manager does for an outbound it creates
	return &Lazy{
		ctx:    ctx,
		router: router,
		logger: logger,
		kind:   "outbound",
		create: func(createOptions any) (adapter.Outbound, error) {
			return registry.CreateOutbound(lazyContext(ctx, tag), router, logger, tag, options.Type, createOptions)
		},
		heldOptions:  options.HeldOptions,
		tag:          tag,
		typ:          options.Type,
		options:      options.Options,
		dependencies: options.Dependencies,
	}, nil
}

// lazyContext is the context of the real outbound, with its tag as the box gives it to an outbound
// that is not lazy. That is close to 1 KB, so it is made when it is needed: a profile of 1,500
// proxies at rest kept 1.3 MB of them.
func lazyContext(ctx context.Context, tag string) context.Context {
	if tag == "" {
		return ctx
	}
	return adapter.WithContext(ctx, &adapter.InboundContext{Outbound: tag})
}

// NewLazyEndpoint is the stand-in of a lazy endpoint, created by the endpoint registry.
func NewLazyEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.HLazyOptions) (adapter.Endpoint, error) {
	registry := service.FromContext[adapter.EndpointRegistry](ctx)
	if registry == nil {
		return nil, E.New("missing endpoint registry in context")
	}
	if options.Type == "" || options.Type == C.TypeHLazy {
		return nil, E.New("lazy endpoint: missing type")
	}
	return &LazyEndpoint{&Lazy{
		ctx:    ctx,
		router: router,
		logger: logger,
		kind:   "endpoint",
		create: func(createOptions any) (adapter.Outbound, error) {
			return registry.Create(ctx, router, logger, tag, options.Type, createOptions)
		},
		heldOptions:  options.HeldOptions,
		tag:          tag,
		typ:          options.Type,
		options:      options.Options,
		dependencies: options.Dependencies,
	}}, nil
}

// LazyEndpoint is the stand-in of a lazy endpoint. Only it carries the endpoint marker, so the
// outbound manager hands it to the endpoint manager while a lazy outbound stays an outbound.
type LazyEndpoint struct {
	*Lazy
}

func (l *LazyEndpoint) IsEndpoint() {}

// Type is the type of the real outbound: what the lazy one stands for.
func (l *Lazy) Type() string {
	return l.typ
}

func (l *Lazy) Tag() string {
	return l.tag
}

// Network is what the real outbound carries, once it was created; TCP and UDP until then.
func (l *Lazy) Network() []string {
	l.access.Lock()
	defer l.access.Unlock()
	if l.network != nil {
		return l.network
	}
	return []string{N.NetworkTCP, N.NetworkUDP}
}

func (l *Lazy) Dependencies() []string {
	return l.dependencies
}

func (l *Lazy) DisplayType() string {
	if inner, release := l.use(); inner != nil {
		defer release()
		if displayer, ok := inner.(interface{ DisplayType() string }); ok {
			return displayer.DisplayType()
		}
	}
	return C.ProxyDisplayName(l.typ)
}

// Status is the real outbound's; without one, ready, as a connection creates it, or failed when
// it could not be created the last time.
func (l *Lazy) Status() adapter.Status {
	l.access.Lock()
	inner, failure := l.inner, l.failure
	l.access.Unlock()
	switch {
	case inner != nil:
		return inner.Status()
	case failure != nil:
		return adapter.StatusFailed
	}
	return adapter.StatusReady
}

func (l *Lazy) StatusError() error {
	l.access.Lock()
	inner, failure := l.inner, l.failure
	l.access.Unlock()
	if inner != nil {
		return adapter.StatusError(inner)
	}
	return failure
}

// AuthEndpoint is the real outbound when there is one and its server can ask the user for a code.
func (l *Lazy) AuthEndpoint() (adapter.VPNAuthResponder, func()) {
	inner, release := l.use()
	if inner == nil {
		return nil, func() {}
	}
	endpoint, canAsk := inner.(adapter.VPNAuthResponder)
	if !canAsk {
		release()
		return nil, func() {}
	}
	return &lazyAuthEndpoint{VPNAuthResponder: endpoint, lazy: l}, release
}

// lazyAuthEndpoint is the real outbound, for the user's answer: the login goes on after it with nothing
// pending, and with the last dial long ago, so the lazy outbound has to know of it to stay (signingIn).
type lazyAuthEndpoint struct {
	adapter.VPNAuthResponder
	lazy *Lazy
}

func (e *lazyAuthEndpoint) CompleteAuthChallenge(challengeID string, response adapter.VPNAuthResponse) error {
	if err := e.VPNAuthResponder.CompleteAuthChallenge(challengeID, response); err != nil {
		return err
	}
	e.lazy.access.Lock()
	e.lazy.loginUntil = time.Now().Add(lazyLogin)
	e.lazy.access.Unlock()
	return nil
}

// signingInLocked reports a login that goes on after the user's answer. Once it ended, with a tunnel or an
// error, the real outbound stays as after a connection: for the first one, or for the app to read
// the error. access must be held.
func (l *Lazy) signingInLocked() bool {
	if l.loginUntil.IsZero() {
		return false
	}
	endpoint, canAsk := l.inner.(adapter.VPNAuthResponder)
	if canAsk && time.Now().Before(l.loginUntil) && endpoint.VPNStatus().State() == adapter.VPNStateConnecting {
		return true
	}
	l.loginUntil = time.Time{}
	l.idleAt = time.Now().Add(lazyLinger)
	return false
}

func (l *Lazy) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	l.access.Lock()
	if stage == adapter.StartStateInitialize {
		l.parent = scope
		if l.pending {
			l.scope = adapter.NewScope(scope.Context(), l.logger)
		}
	}
	inner, innerScope, pending := l.inner, l.scope, l.pending
	if pending && stage == adapter.StartStateStarted {
		l.pending = false
	}
	l.access.Unlock()
	if stage == adapter.StartStateInitialize {
		scope.Add(l.Close)
	}
	if !pending {
		return nil
	}
	// held before the box started: the real one starts with the box, a stage at a time
	if lifecycle, isLifecycle := adapter.AsLifecycle(inner); isLifecycle {
		err := innerScope.Start(l.kind+"/"+l.typ+"["+l.tag+"]", lifecycle, stage)
		if err != nil {
			return err
		}
		if stage == adapter.StartStateStarted {
			wakeOnDemand(inner)
		}
	}
	return nil
}

// wakeOnDemand connects a real endpoint with on_demand, which starts suspended until the reference manager finds
// that the routing uses it. That one does not know it: it is here because something uses it, and is closed when
// nothing does.
func wakeOnDemand(inner adapter.Outbound) {
	if endpoint, isEndpoint := inner.(adapter.OnDemandEndpoint); isEndpoint && endpoint.OnDemand() {
		endpoint.SetKeepIdleConnections(true)
	}
}

// Hold creates the real one now, when it is not there, and keeps it until release: it is never
// unloaded while held. Before the box starts it is only created, and starts with the stand-in.
func (l *Lazy) Hold() (adapter.Outbound, func(), error) {
	l.loadAccess.Lock()
	l.access.Lock()
	inner, parent, closed := l.inner, l.parent, l.closed
	l.access.Unlock()
	var err error
	switch {
	case closed:
		err = E.New(l.kind, " closed")
	case inner == nil && parent == nil:
		// created at the start, as the endpoint would be without lazy: from the config's own options
		createOptions := l.options
		if l.heldOptions != nil {
			createOptions = l.heldOptions
		}
		inner, err = l.create(createOptions)
		if err == nil {
			l.access.Lock()
			l.inner, l.network, l.pending = inner, inner.Network(), true
			l.access.Unlock()
		}
	case inner == nil:
		inner, err = l.loadLocked()
	}
	if err == nil {
		l.access.Lock()
		l.holds++
		l.conns++
		l.users++
		l.access.Unlock()
	}
	l.loadAccess.Unlock()
	if err != nil {
		return nil, nil, err
	}
	var once sync.Once
	return inner, func() {
		once.Do(func() {
			l.access.Lock()
			l.holds--
			l.access.Unlock()
			l.connClosed()
		})
	}, nil
}

// Held reports whether something holds the real one (Hold).
func (l *Lazy) Held() bool {
	l.access.Lock()
	defer l.access.Unlock()
	return l.holds > 0
}

// Close closes the real outbound, whatever uses it, for good.
func (l *Lazy) Close() error {
	l.access.Lock()
	l.closed = true
	if l.timer != nil {
		l.timer.Stop()
	}
	l.access.Unlock()
	l.loadAccess.Lock()
	defer l.loadAccess.Unlock()
	l.access.Lock()
	inner, scope := l.inner, l.scope
	l.inner, l.scope = nil, nil
	l.access.Unlock()
	if inner != nil && scope == nil { // held, created, and the box never started
		return common.Close(inner)
	}
	if inner == nil {
		return nil
	}
	return scope.Close()
}

func (l *Lazy) Loaded() bool {
	l.access.Lock()
	defer l.access.Unlock()
	return l.inner != nil
}

func (l *Lazy) Acquire() func() {
	l.access.Lock()
	l.users++
	l.access.Unlock()
	var once sync.Once
	return func() { once.Do(func() { l.release(false) }) }
}

// Unload closes the real outbound, at once or when the last connection through it closes. A dial or a test
// still under way does not hold it: one that hangs on a dead server would keep the outbound for
// good, and closing the outbound is what ends it.
func (l *Lazy) Unload() {
	l.access.Lock()
	l.idleAt, l.loginUntil = time.Time{}, time.Time{}
	l.unwanted = true
	l.access.Unlock()
	l.unload(true)
}

// MultiplexEnabled is the real outbound's, which it creates for that: the URL test asks it right
// before it dials, to open the shared session first and time a request on it.
func (l *Lazy) MultiplexEnabled() bool {
	inner, err := l.acquire()
	if err != nil {
		return false
	}
	defer l.release(false)
	multiplex, isMultiplex := inner.(adapter.OutboundWithMultiplex)
	return isMultiplex && multiplex.MultiplexEnabled()
}

func (l *Lazy) InterfaceUpdated(ctx context.Context) {
	inner, release := l.use()
	if inner == nil {
		return
	}
	defer release()
	if listener, isListener := inner.(adapter.InterfaceUpdateListener); isListener {
		listener.InterfaceUpdated(ctx)
	}
}

func (l *Lazy) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	inner, err := l.acquire()
	if err != nil {
		return nil, err
	}
	conn, err := inner.DialContext(ctx, network, destination)
	if err != nil {
		l.release(true)
		return nil, err
	}
	l.opened()
	return &lazyConn{Conn: conn, lazy: l}, nil
}

func (l *Lazy) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	inner, err := l.acquire()
	if err != nil {
		return nil, err
	}
	conn, err := inner.ListenPacket(ctx, destination)
	if err != nil {
		l.release(true)
		return nil, err
	}
	l.opened()
	return &lazyPacketConn{NetPacketConn: bufio.NewPacketConn(conn), lazy: l}, nil
}

// opened counts a connection that a dial, already counted as a user, opened.
func (l *Lazy) opened() {
	l.access.Lock()
	l.conns++
	l.access.Unlock()
}

// connClosed gives back a connection: its count and its use.
func (l *Lazy) connClosed() {
	l.access.Lock()
	l.conns--
	l.access.Unlock()
	l.release(true)
}

// use is the real outbound when there is one, held until release is called; nil otherwise.
func (l *Lazy) use() (adapter.Outbound, func()) {
	l.access.Lock()
	defer l.access.Unlock()
	if l.inner == nil {
		return nil, nil
	}
	l.users++
	return l.inner, func() { l.release(false) }
}

// acquire is the real outbound, created when there is none, held until release is called.
func (l *Lazy) acquire() (adapter.Outbound, error) {
	l.access.Lock()
	if l.closed {
		l.access.Unlock()
		return nil, E.New("outbound closed")
	}
	l.users++ // first, so that it is not unloaded from here on
	l.unwanted = false
	inner := l.inner
	l.access.Unlock()
	if inner != nil {
		return inner, nil
	}
	inner, err := l.load()
	if err != nil {
		l.release(false)
		return nil, err
	}
	return inner, nil
}

// load creates and starts the real outbound, unless another caller just did.
func (l *Lazy) load() (adapter.Outbound, error) {
	l.loadAccess.Lock()
	defer l.loadAccess.Unlock()
	return l.loadLocked()
}

// loadLocked is load with loadAccess held.
func (l *Lazy) loadLocked() (adapter.Outbound, error) {
	l.access.Lock()
	inner, parent, closed := l.inner, l.parent, l.closed
	failure := l.failure
	if failure != nil && time.Since(l.failedAt) >= lazyRetry {
		failure = nil
	}
	l.access.Unlock()
	switch {
	case inner != nil:
		return inner, nil
	case closed:
		return nil, E.New(l.kind, " closed")
	case parent == nil:
		return nil, E.New(l.kind, " not started")
	case failure != nil:
		return nil, failure
	}
	name := l.kind + "/" + l.typ + "[" + l.tag + "]"
	scope := adapter.NewScope(parent.Context(), l.logger)
	created, err := l.create(l.options)
	if err == nil {
		if lifecycle, isLifecycle := adapter.AsLifecycle(created); isLifecycle {
			for _, stage := range adapter.ListStartStages {
				if err = scope.Start(name, lifecycle, stage); err != nil {
					break
				}
			}
		}
		if err == nil {
			wakeOnDemand(created)
		}
	}
	l.access.Lock()
	if err == nil && l.closed {
		err = E.New(l.kind, " closed")
	}
	if err != nil {
		if !l.closed {
			l.failure, l.failedAt = E.Cause(err, "load ", name), time.Now()
			err = l.failure
		}
		l.access.Unlock()
		_ = scope.Close()
		l.logger.Error(err)
		return nil, err
	}
	l.inner, l.scope, l.network, l.failure = created, scope, created.Network(), nil
	l.loads++
	l.access.Unlock()
	l.logger.Debug("lazy ", l.kind, " loaded")
	return created, nil
}

// release gives back what acquire, use or Acquire held. linger: it was a connection, so the real
// outbound stays for the next one, when this was the last use of it.
func (l *Lazy) release(linger bool) {
	l.access.Lock()
	l.users--
	if l.users > 0 || l.inner == nil || l.closed {
		l.access.Unlock()
		return
	}
	if linger && !l.unwanted && !l.asleep() { // while the device sleeps nothing lingers, see CloseIdleConnections
		l.idleAt = time.Now().Add(lazyLinger)
	}
	wait := time.Until(l.idleAt)
	if wait > 0 {
		l.armLocked(wait)
	}
	l.access.Unlock()
	if wait <= 0 {
		go l.unloadIdle()
	}
}

func (l *Lazy) unloadIdle() {
	l.unload(false)
}

// armLocked has unloadIdle run after wait; access must be held.
func (l *Lazy) armLocked(wait time.Duration) {
	if l.timer == nil {
		l.timer = time.AfterFunc(wait, l.unloadIdle)
	} else {
		l.timer.Reset(wait)
	}
}

// unload closes the real outbound when nothing uses it and its time is over; otherwise it does
// nothing, or waits for that time. now: also under a dial or a test, and whatever the time; never
// under an open connection.
func (l *Lazy) unload(now bool) {
	l.loadAccess.Lock()
	defer l.loadAccess.Unlock()
	l.access.Lock()
	if l.inner == nil || l.closed || l.conns > 0 || (l.users > 0 && !now) {
		l.access.Unlock()
		return
	}
	// still registering or searching (WARP): closing it would start that over, so it stays
	// until it is through, or until it is unloaded on purpose (keep top puts it to rest). So does
	// one whose server waits for the user's answer, or signs in with it: a new login would send
	// another code
	if !now && (adapter.IsWarming(l.inner.Status()) || adapter.PendingAuthChallenge(l.inner) != nil || l.signingInLocked()) {
		l.armLocked(lazyLinger)
		l.access.Unlock()
		return
	}
	if wait := time.Until(l.idleAt); wait > 0 {
		l.armLocked(wait)
		l.access.Unlock()
		return
	}
	scope := l.scope
	l.inner, l.scope = nil, nil
	l.access.Unlock()
	if err := scope.Close(); err != nil {
		l.logger.Debug("lazy ", l.kind, " unloaded: ", err)
		return
	}
	l.logger.Debug("lazy ", l.kind, " unloaded")
}

type lazyConn struct {
	net.Conn
	lazy *Lazy
	once sync.Once
}

func (c *lazyConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.lazy.connClosed)
	return err
}

func (c *lazyConn) ReaderReplaceable() bool {
	return true
}

func (c *lazyConn) WriterReplaceable() bool {
	return true
}

func (c *lazyConn) Upstream() any {
	return c.Conn
}

type lazyPacketConn struct {
	N.NetPacketConn
	lazy *Lazy
	once sync.Once
}

func (c *lazyPacketConn) Close() error {
	err := c.NetPacketConn.Close()
	c.once.Do(c.lazy.connClosed)
	return err
}

func (c *lazyPacketConn) ReaderReplaceable() bool {
	return true
}

func (c *lazyPacketConn) WriterReplaceable() bool {
	return true
}

func (c *lazyPacketConn) Upstream() any {
	return c.NetPacketConn
}

// DeriveOutbound is the real outbound's, for a reference with parameters ({"tag": ..., "peer": ...}): the
// real one is created for it and stays, as the derived outbound goes through it.
func (l *Lazy) DeriveOutbound(parameters json.RawMessage) (adapter.Outbound, error) {
	inner, release, err := l.Hold()
	if err != nil {
		return nil, err
	}
	provider, supported := inner.(adapter.ParameterizedOutbound)
	if !supported {
		release()
		return nil, E.New(l.kind, "/", l.typ, "[", l.tag, "] does not support parameters")
	}
	derived, err := provider.DeriveOutbound(parameters)
	if err != nil {
		release()
		return nil, err
	}
	if derived == inner { // the parameters name what the outbound is anyway: the stand-in's own tag
		return l, nil
	}
	return derived, nil
}
