package monitoring

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"

	"github.com/sagernet/sing-box/hiddify/ipinfo"
	"github.com/sagernet/sing/common/x/list"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service/pause"
)

const TimeoutDelay uint16 = 65535

var _ adapter.ConnectionTracker = (*OutboundMonitoring)(nil)
var _ adapter.LifecycleService = (*OutboundMonitoring)(nil)
var _ adapter.InterfaceUpdateListener = (*OutboundMonitoring)(nil)

const (
	defaultWorkerCount    = 10
	defaultDebounceWindow = 500 * time.Millisecond
	defaultURLTestTimeout = 5 * time.Second
	defaultIdleTimeout    = 10 * time.Minute
	defaultInterval       = 5 * time.Minute
	defaultURLTest        = "https://www.gstatic.com/generate_204"
)

// H: a test broken by a network reset waits this long, for the reset to end, then runs again
const networkResetWait = time.Second

// H: how long after the last network change every outbound is tested again
const networkRetestDelay = 2 * time.Second

// H: a test whose outbound or detour is not ready is tried again after dependencyWait, at most
// dependencyWaits times; then it runs anyway, so a detour that never gets a result cannot hold it
const (
	dependencyWait  = 3 * time.Second
	dependencyWaits = 10
)

// func RegisterService(registry *boxService.Registry) {
// 	boxService.Register[option.MonitoringOptions](registry, C.TypeOutboundMonitor, func(ctx context.Context, logger log.ContextLogger, tag string, options option.MonitoringOptions) (adapter.Service, error) {
// 		return NewOutboundMonitoring(ctx, logger, tag, options)
// 	})
// }

func Get(ctx context.Context) *OutboundMonitoring {
	return service.PtrFromContext[OutboundMonitoring](ctx)
}

// OutboundMonitoring orchestrates URL testing and traffic sampling for outbounds.
type OutboundMonitoring struct {
	outboundManager  adapter.OutboundManager
	logger           log.ContextLogger
	cache            adapter.CacheFile
	ctx              context.Context
	cancel           context.CancelFunc
	tag              string
	pause            pause.Manager
	pauseCallback    *list.Element[pause.Callback]
	started          bool
	closed           bool                     // H: set by Close; with started, guarded by access: Touch starts nothing after it
	urls             atomic.Pointer[[]string] // H: the test URLs, in the order they are tried; a hot reload replaces them, see SetURLs
	ipInfoURL        string
	ipv6Access       sync.Mutex                // H: guards ipv6
	ipv6             map[string]*ipv6Knowledge // H: what is known of each outbound's IPv6, see h_ipv6.go
	verifyIPv6       bool                      // H: option.MonitoringOptions.VerifyIPv6
	quality          atomic.Pointer[quality]   // H: what is measured beyond the URL test (jitter, transfer check); a hot reload sets it, see h_schedule.go
	ipv6Declared     map[string]bool           // H: option.MonitoringOptions.IPv6Declared
	serverIPs        serverIpInfos             // H: the IP info of the servers looked up in this run, see h_server_ipinfo.go
	ipLookups        chan struct{}             // H: a slot per running exit IP lookup, see h_exit_ipinfo.go
	ipLookingUp      sync.Map                  // H: the outbounds (adapter.Outbound) whose exit IP lookup runs, see h_exit_ipinfo.go
	ipWaiting        ipLookupQueue             // H: the exit IP lookups that wait for a slot, see h_exit_ipinfo.go
	currentLinkIndex atomic.Uint32
	access           sync.Mutex
	idleTimeout      atomic.Int64 // H: a time.Duration, see idle(); a hot reload sets it
	lastActive       common.TypedValue[time.Time]
	workersRunning   atomic.Bool
	mainInterval     atomic.Int64 // H: a time.Duration, see interval(); a hot reload sets it
	debounceWindow   time.Duration
	urlTestTimeout   time.Duration
	onDemand         []time.Duration                     // H: see option.MonitoringOptions.OnDemandTimeouts
	parkLazy         atomic.Bool                         // H: keep top is on: the lazy outbounds not in active rest, see h_parked.go
	keepTop          keepTopState                        // H: see h_keep_top.go
	keepTopSeparate  atomic.Pointer[[]*keepTopState]     // H: see h_keep_top_separate.go
	parkAccess       sync.Mutex                          // H: one SetActive at a time
	active           atomic.Pointer[map[string]struct{}] // H: the lazy outbounds that do not rest
	workersCount     int
	history          adapter.URLTestHistoryStorage

	mainTicker *time.Ticker

	normalQueue chan *testTask
	silentTests chan struct{} //H: the open tests that no worker waits for, see h_silent.go

	// H: outbounds and groups, replaced as a whole when outbounds are hot reloaded
	registry     atomic.Pointer[monitoringRegistry]
	reloadAccess sync.Mutex
	// earlyObservers are the observers of groups subscribed to before they were registered, by
	// tag; guarded by reloadAccess. See h_registry.go. //H
	earlyObservers map[string]*Broadcaster[GroupEvent] //H

	cacheDirty atomic.Bool
	remembered *rememberedResults // H: the results of outbounds the config no longer has, see h_remembered.go

	failureCheck atomic.Pointer[failureCheck] // H: nil is off; a hot reload sets it, see h_failure_check.go
	dialFailures sync.Map                     // H: *dialFailures by outbound tag, see h_failure_check.go
	siteFailures siteFailures                 // H: the sites that fail through an outbound, see h_site_failures.go
	outage       outageState                  // H: whether no proxy works, see h_outage.go
	answered     answeredHosts                // H: the hosts that answered through any outbound, see h_failure_check.go
	siteRoutes   siteRoutes                   // H: see h_site_routes.go

	transferStop atomic.Pointer[context.CancelFunc] // H: ends the transfer check that runs; nil when none does, see h_transfer_rest.go

	cycleSeq     atomic.Uint64 // H: a typed atomic, 8-byte aligned also on 32-bit ARM, where a bare uint64 used with atomic.AddUint64 panics
	cycleRunning atomic.Bool
	networkSeq   atomic.Uint64 //H: counts network resets, see executeTask

	retestGap     time.Duration // H: see h_retest_gap.go
	networkRetest *time.Timer   // H: the pending retest after a network change, guarded by access
	retestOnWake  atomic.Bool   // H: a retest waits for the device to wake, see h_retest_sleep.go
	cycleAgain    atomic.Bool   // H: a cycle that ran during a network change runs once more
	periodicCycle atomic.Bool   // H: the running cycle is a regular one of the schedule, see h_cycle.go
	cycleStarted  atomic.Value  // H: time.Time, see CycleStartedAt

	workerWG    sync.WaitGroup
	schedulerWG sync.WaitGroup
	closerOnce  sync.Once
}

// InterfaceUpdated implements [adapter.InterfaceUpdateListener]. H: called by the network reset,
// which closes every connection, the running URL tests included.
func (m *OutboundMonitoring) InterfaceUpdated(ctx context.Context) {
	m.networkSeq.Add(1)
	m.stopTransfers() //H
}

// NetworkChanged makes every outbound be tested again once the network has settled: what was
// measured on the previous network says nothing about the new one, or about having none. A burst
// of changes is one retest.
func (m *OutboundMonitoring) NetworkChanged() {
	m.access.Lock()
	defer m.access.Unlock()
	if !m.started {
		return
	}
	if m.networkRetest != nil {
		m.networkRetest.Reset(networkRetestDelay)
		return
	}
	m.networkRetest = time.AfterFunc(networkRetestDelay, m.retestAll)
}

func (m *OutboundMonitoring) retestAll() {
	m.access.Lock()
	m.networkRetest = nil
	m.access.Unlock()
	select {
	case <-m.ctx.Done():
		return
	default:
	}
	if m.retestAsleep() { //H: see h_retest_sleep.go
		m.logger.Info("network changed while the device sleeps: every outbound is tested once it wakes") //H
		return                                                                                           //H
	} //H
	m.logger.Info("network changed, testing every outbound again")
	m.siteFailures.clear() //H: failed on the old network, or while there was none
	for _, state := range m.reg().outbounds {
		state.mu.Lock()
		state.invalid = true
		state.mu.Unlock()
		state.dropWaiting() //H: every outbound is tested now
	}
	m.Touch()
	m.periodicCycle.Store(false) //H: the results are of the old network; the groups take the new ones at once
	if !m.startCycleOnce() {
		// a cycle is running: its results may predate the change, so it runs once more
		m.runAgain() //H
	}
}

// Name implements [adapter.LifecycleService].
func (m *OutboundMonitoring) Name() string {
	return "outbound-monitoring"
}

func (m *OutboundMonitoring) OutboundsHistory(groupTag string) map[string]*adapter.URLTestHistory {

	histories := make(map[string]*adapter.URLTestHistory)

	registry := m.reg()
	if registry == nil { // before Start
		return histories
	}
	grp, ok := registry.groups[groupTag]
	if !ok {
		return histories
	}
	//m.logger.Debug("collecting history for group ", groupTag, " with ", len(grp.outbounds), " outbounds")
	for outboundTag := range grp.outbounds {
		if groupTag != "" && m.Parked(outboundTag) { //H: a group does not use a member that rests
			continue //H
		} //H
		histories[outboundTag] = m.confirmed(groupTag, outboundTag, m.getUrlTest(outboundTag)) //H
		// m.logger.Error("checking history for outbound ", outboundTag)

	}
	return histories
}

func (m *OutboundMonitoring) getUrlTest(outboundTag string) *adapter.URLTestHistory {
	state, ok := m.reg().outbounds[outboundTag]
	if !ok {
		return nil
	}

	if grp, ok := m.reg().groups[outboundTag]; ok {
		realtag := RealTag(state.outbound)
		//m.logger.Debug("outbound ", outboundTag, " is a group, checking group ", grp.tag, " with real tag ", realtag)
		if realtag != "" && realtag != outboundTag {
			return m.getUrlTest(realtag)
		}

		return m.getMinGroupOutboundHistory(grp.tag)

	}
	state.mu.Lock()
	his := state.history
	his.IsFromCache = state.from_cache
	state.mu.Unlock()
	return &his

}

func (m *OutboundMonitoring) getMinGroupOutboundHistory(groupTag string) *adapter.URLTestHistory {
	grp, ok := m.reg().groups[groupTag]
	if !ok {
		return nil
	}
	var minHis *adapter.URLTestHistory
	var minHisFromCache *adapter.URLTestHistory
	var read adapter.URLTestHistory //H: of each member in turn, a copy only of the ones kept
	for outboundTag := range grp.outbounds {
		if !m.readUrlTest(outboundTag, &read) || read.Delay == 0 || m.Parked(outboundTag) { //H
			continue
		}
		his := &read //H
		if !his.IsFromCache {
			if minHis == nil {
				minHis = common.Ptr(read) //H
			} else if his.Delay < minHis.Delay {
				minHis.Delay = his.Delay
				takeIpInfo(minHis, his) //H: the exit and the server of one member, see h_server_ipinfo.go
			} else if minHis.IpInfo == nil {
				takeIpInfo(minHis, his) //H: the exit and the server of one member, see h_server_ipinfo.go
			}
		} else {
			if minHisFromCache == nil {
				minHisFromCache = common.Ptr(read) //H
			} else if his.Delay < minHisFromCache.Delay {
				minHisFromCache.Delay = his.Delay
				takeIpInfo(minHisFromCache, his) //H
			} else if minHisFromCache.IpInfo == nil {
				takeIpInfo(minHisFromCache, his) //H
			}
		}
	}

	final := minHis
	if minHis == nil || minHis.Delay >= TimeoutDelay {
		final = minHisFromCache
	} else if minHisFromCache != nil && minHis.IpInfo == nil {
		takeIpInfo(final, minHisFromCache) //H
	}

	return final

}

func (m *OutboundMonitoring) RoutedConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) net.Conn {
	m.Touch()
	return conn
}
func (m *OutboundMonitoring) RoutedPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) N.PacketConn {
	m.Touch()
	return conn
}

type noopFlowTracker struct{}

func (noopFlowTracker) AttachFlow(tun.FlowHandle)     {}
func (noopFlowTracker) CountForward(int)              {}
func (noopFlowTracker) CountReverse(int)              {}
func (noopFlowTracker) FlowEstablished()              {}
func (noopFlowTracker) CloseFlow(tun.FlowCloseReason) {}

func (m *OutboundMonitoring) RoutedFlow(ctx context.Context, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) tun.FlowTracker {
	m.Touch()
	return noopFlowTracker{}
}

// NewOutboundMonitoring creates and starts a monitoring instance.
func NewOutboundMonitoring(ctx context.Context, logger log.ContextLogger, options option.MonitoringOptions) (*OutboundMonitoring, error) {
	if options.Interval <= 0 {
		options.Interval = badoption.Duration(defaultInterval)
	}
	if options.Workers <= 0 {
		options.Workers = defaultWorkerCount
	}
	if options.URLTestTimeout <= 0 {
		options.URLTestTimeout = badoption.Duration(defaultURLTestTimeout)
	}
	if options.IdleTimeout <= 0 {
		options.IdleTimeout = badoption.Duration(defaultIdleTimeout)
	}
	if options.DebounceWindow <= 0 {
		options.DebounceWindow = badoption.Duration(defaultDebounceWindow)
	}
	onDemand := onDemandTimeouts(options.OnDemandTimeouts) //H
	retestGap := options.RetestGap.Build()                 //H
	if retestGap <= 0 {                                    //H
		retestGap = defaultRetestGap //H
	} //H

	var history adapter.URLTestHistoryStorage
	if historyFromCtx := service.PtrFromContext[urltest.HistoryStorage](ctx); historyFromCtx != nil {
		history = historyFromCtx
	} else if clashServer := service.FromContext[adapter.ClashServer](ctx); clashServer != nil {
		history = clashServer.HistoryStorage()
	} else {
		history = urltest.NewHistoryStorage()
	}

	ctx, cancel := context.WithCancel(ctx)
	m := &OutboundMonitoring{
		ctx:             ctx,
		cancel:          cancel,
		ipInfoURL:       options.IpInfoURL,
		ipv6:            make(map[string]*ipv6Knowledge), //H
		verifyIPv6:      options.VerifyIPv6,              //H
		ipv6Declared:    options.IPv6Declared,            //H
		pause:           service.FromContext[pause.Manager](ctx),
		started:         false,
		logger:          logger,
		outboundManager: service.FromContext[adapter.OutboundManager](ctx),

		history: history,

		workersCount:   options.Workers,
		urlTestTimeout: options.URLTestTimeout.Build(),
		debounceWindow: options.DebounceWindow.Build(),
		onDemand:       onDemand,                                 //H
		retestGap:      retestGap,                                //H
		remembered:     newRememberedResults(options.Remembered), //H: see h_remembered.go

		normalQueue: make(chan *testTask, 10000),
		silentTests: make(chan struct{}, (silentFactor-1)*options.Workers), //H
		ipLookups:   make(chan struct{}, ipLookupSlots),                    //H: see h_exit_ipinfo.go
	}
	m.registry.Store(newMonitoringRegistry())
	m.storeSchedule(options)                                     //H: interval, idle timeout, jitter
	urls := urlsOf(options.URLs)                                 //H: see h_urls.go
	m.urls.Store(&urls)                                          //H
	m.keepTop.options = options.KeepTop                          //H
	m.parkLazy.Store(options.KeepTop != nil)                     //H
	if service.FromContext[adapter.IPv6Capability](ctx) == nil { //H: what the DNS router and the route ask
		service.MustRegister[adapter.IPv6Capability](ctx, m) //H
	} //H
	if service.FromContext[adapter.DialObserver](ctx) == nil { //H: what the router tells of its connections, see h_failure_check.go
		service.MustRegister[adapter.DialObserver](ctx, m) //H
	} //H

	return m, nil
}

func (m *OutboundMonitoring) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateInitialize {
		scope.Add(m.Close)            // H: closed with the box
		m.ipLookupsFollowPause(scope) //H
		m.transfersFollowPause(scope) //H
	}
	m.logger.Info("starting outbound monitoring ", stage)
	switch stage {
	case adapter.StartStateInitialize:
		m.cache = service.FromContext[adapter.CacheFile](m.ctx)
		m.reloadAccess.Lock() //H: the early observers
		registry, err := m.buildRegistry(newMonitoringRegistry())
		m.reloadAccess.Unlock() //H
		if err != nil {
			return err
		}
		m.registry.Store(registry)
		m.logger.Info("registered ", len(registry.outbounds), " outbounds for monitoring")
		m.logger.Info("registered ", len(registry.groups), " outbound groups for monitoring")
		m.loadHistory()
		m.seedIPv6Knowledge() //H: what the cache and the links' declarations say
		m.keepTopStart()      //H: the first stage, which the first cycle tests
	case adapter.StartStatePostStart:
		for i := 0; i < m.workersCount; i++ {
			m.workerWG.Add(1)
			go m.workerLoop()
		}
		for _, grp := range m.reg().groups {
			m.schedulerWG.Add(1)
			go m.groupNotifierLoop(grp)
		}

		m.access.Lock()             //H
		m.started = true            //H: read by Touch and NetworkChanged under access
		m.access.Unlock()           //H
		m.keepTopFollowPause(scope) //H
		m.retestFollowPause(scope)  //H
		m.keepTopEvaluate()         // H: the selectors have their selection now
		m.testSelections()          // H: the selected proxies first, before the cycle Touch starts
		m.Touch()
	}

	return nil
}

func (m *OutboundMonitoring) startTimerWorkers() {
	if !m.workersRunning.CompareAndSwap(false, true) {
		return
	}
	m.mainTicker = time.NewTicker(m.interval()) //H
	m.lastActive.Store(time.Now())              // H: the Touch that restarts the workers is activity too

	m.pauseCallback = pause.RegisterTicker(m.pause, m.mainTicker, m.interval(), nil) //H
	m.schedulerWG.Add(1)
	go m.scheduleLoop(m.mainTicker) // H: the field is cleared by stopTimerWorkers
}
func (m *OutboundMonitoring) stopTimerWorkers() {
	m.access.Lock() // H: mainTicker is also read by Touch
	defer m.access.Unlock()
	if !m.workersRunning.CompareAndSwap(true, false) {
		return
	}
	m.mainTicker.Stop()
	m.mainTicker = nil
	if m.cacheDirty.Load() {
		m.saveHistory()
	}

	m.pause.UnregisterCallback(m.pauseCallback)
}

// SignalChange reports that an outbound changed without a URL test, e.g. a selector switched
// to another outbound. Subscribers of every group containing it, or containing an outbound
// that depends on it (detour chain), get an event; those dependents are re-tested because
// their path changed. Non-blocking.
//
// Selection is published to subscribers immediately. The debounced notifyCh path is for
// URL-test bursts and must not delay SelectOutbound observers (OutboundsInfo streams).
func (m *OutboundMonitoring) SignalChange(outboundTag string) error {
	if m.getState(outboundTag) == nil {
		return errors.New("outbound not registered")
	}
	m.signalChange(outboundTag, make(map[string]bool))
	m.flushSelectionEvents(outboundTag)
	m.testDependents(outboundTag) //H
	m.testSelected(outboundTag)   // H: the new selection itself, now
	m.keepTopEvaluate()           // H: a selected lazy outbound comes out of rest
	return nil
}

// flushSelectionEvents publishes Priority GroupEvents so AllProxiesInfoStream can skip its
// debounce and other subscribers observe the new Selected tag without waiting for
// groupNotifierLoop debounce.
func (m *OutboundMonitoring) flushSelectionEvents(outboundTag string) {
	seen := make(map[string]bool)
	flush := func(tag string) {
		if seen[tag] {
			return
		}
		seen[tag] = true
		m.emitGroupEventPriority(tag, time.Time{})
	}
	if _, isGroup := m.reg().groups[outboundTag]; isGroup {
		flush(outboundTag)
	}
	if state := m.getState(outboundTag); state != nil {
		for _, tag := range state.groupTags {
			flush(tag)
		}
	}
	// Catch-all "" group is what AllProxiesInfoStream / MainOutboundsInfo subscribe to.
	flush("")
}

func (m *OutboundMonitoring) signalChange(outboundTag string, visited map[string]bool) {
	if visited[outboundTag] {
		return
	}
	visited[outboundTag] = true
	if _, isGroup := m.reg().groups[outboundTag]; isGroup {
		m.emitGroupEvent([]string{outboundTag})
	}
	state := m.getState(outboundTag)
	if state == nil {
		return
	}
	m.emitGroupEvent(state.groupTags)
	for _, dependent := range state.dependenciesInverse {
		m.signalChange(dependent, visited)
	}
}
func (m *OutboundMonitoring) TestNow(outboundTag string) error {
	m.keepTopAsked()                                            //H
	m.testDependents(outboundTag)                               //H
	return m.testNow(outboundTag, true, "asked for by the app") //H
}
func (m *OutboundMonitoring) testNow(outboundTag string, priority bool, reason string) error { //H: reason
	if grp, ok := m.reg().groups[outboundTag]; ok {
		for tag := range grp.outbounds {
			if m.Parked(tag) { //H: a test of the group is of the members it uses
				continue //H
			} //H
			m.testNow(tag, false, "member of "+outboundTag+", "+reason) //H
		}
	} else {
		state := m.getState(outboundTag)
		if state == nil {
			return errors.New("outbound not registered")
		}

		task := &testTask{
			outboundTag: outboundTag,
			cycleID:     m.cycleSeq.Load(),
			priority:    priority,
			staged:      priority, //H
			reason:      reason,   //H
		}

		if !m.enqueueTask(task) {
			m.logger.Info("MONITORING ", outboundTag, ": not tested again (", reason, "): a test of it is queued or running, or it is unknown") //H
		}
	}
	return nil
}

// InvalidateTest marks the cached test result as invalid so it will be retested.
func (m *OutboundMonitoring) InvalidateTest(outboundTag string) error {
	state := m.getState(outboundTag)
	if state == nil {
		return errors.New("outbound not registered")
	}
	state.mu.Lock()
	state.invalid = true
	state.mu.Unlock()

	m.afterGap(state, false, func(due bool) { //H: not one ping after the other, see h_retest_gap.go
		if !due { //H
			return //H
		} //H
		m.enqueueTask(&testTask{
			outboundTag: outboundTag,
			cycleID:     m.cycleSeq.Load(),
			priority:    true,
			reason:      "a connection through it failed", //H
		})
	}) //H

	return nil
}

func (m *OutboundMonitoring) SubscribeGroup(groupTag string) (observer <-chan GroupEvent, err error) {
	m.reloadAccess.Lock()         //H: with Reload, which registers a group and takes its early observer
	defer m.reloadAccess.Unlock() //H
	if g, ok := m.reg().groups[groupTag]; ok {
		// Buffer a few events so a selection flush is not dropped while the subscriber
		// is coalescing the previous URL-test update.
		return g.observer.Subscribe(8), nil
	}
	return m.earlyObserver(groupTag).Subscribe(8), nil //H: not registered yet, see h_registry.go
}
func (m *OutboundMonitoring) UnsubscribeGroup(groupTag string, observer <-chan GroupEvent) (err error) {
	m.reloadAccess.Lock()         //H
	defer m.reloadAccess.Unlock() //H
	if g, ok := m.reg().groups[groupTag]; ok {
		g.observer.Unsubscribe(observer)
		return nil
	}
	if early, ok := m.earlyObservers[groupTag]; ok { //H
		early.Unsubscribe(observer) //H
		return nil                  //H
	} //H
	return E.New("group not found ", groupTag)
}

func (m *OutboundMonitoring) Close() error {
	m.closerOnce.Do(func() {
		// H: a Touch after this (a URL test group dials on every connection) restarted the
		// workers: a scheduler outside the WaitGroup Wait below, Add racing the Wait
		m.access.Lock()   //H
		m.closed = true   //H
		m.access.Unlock() //H
		m.stopTimerWorkers()
		m.access.Lock()
		if m.networkRetest != nil {
			m.networkRetest.Stop()
			m.networkRetest = nil
		}
		m.access.Unlock()
		m.keepTopClose()                          //H
		m.outageStop()                            //H
		for _, state := range m.reg().outbounds { //H
			state.dropWaiting() //H
		} //H

		// close(m.priorityQueue)
		// close(m.normalQueue)
		for _, g := range m.reg().groups {
			if g.observer != nil {
				g.observer.Close()
			}
		}
		m.cancel()
		m.workerWG.Wait()
		m.schedulerWG.Wait()

	})
	return nil
}

func (m *OutboundMonitoring) scheduleLoop(ticker *time.Ticker) {
	m.logger.Info("outbound monitoring schedule loop started")
	m.startCycleOnce()
	for {
		select {
		case <-m.ctx.Done():
			m.schedulerWG.Done()
			return
		case <-ticker.C:
			if time.Since(m.lastActive.Load()) > m.idle() { //H
				m.schedulerWG.Done()
				m.stopTimerWorkers()
				return
			}
			m.startCycle(true) //H: a regular cycle, during which the groups hold

		}
	}
}

// workerLoop runs the cycle's tests, workers at a time. A test asked for (priority) does not
// wait for a worker: enqueueTask runs it at once. //H
func (m *OutboundMonitoring) workerLoop() {
	defer m.workerWG.Done()
	for {
		select {
		case <-m.ctx.Done():
			return
		case task := <-m.normalQueue:
			m.executeSearching(task) //H
		}
	}
}

func (m *OutboundMonitoring) executeTask(task *testTask) {
	select {
	case <-m.ctx.Done():
		return
	default:
	}

	state := m.reg().outbounds[task.outboundTag]
	if state == nil {
		m.abandon(task, errNotRegistered) //H: a reload removed it while it was queued; see abandon
		return
	}

	state.mu.Lock()
	if state.testing { //H: a test of it runs: its result is this one's, see joinRunningTest
		if state.testURL != m.currentURL() { // but not one against another URL
			go m.testAfter(state.testDone, task)
			state.mu.Unlock()
			return
		}
		state.mu.Unlock()
		if task.priority {
			m.joinRunningTest(task, state)
		} else {
			go m.joinRunningTest(task, state) // the worker is not held for the running test
		}
		return
	}
	state.testing = true
	state.testDone = make(chan struct{}) //H
	state.testURL = m.currentURL()       //H
	state.mu.Unlock()
	defer func() {
		state.mu.Lock()
		state.testing = false
		close(state.testDone) //H
		state.mu.Unlock()
	}()
	if task.waits < dependencyWaits && (!adapter.IsReady(state.outbound) || !m.dependenciesReady(state)) { //H
		reason := "not ready"
		if adapter.IsReady(state.outbound) {
			reason = "detour not ready"
		}
		m.logger.Info("outbound ", task.outboundTag, " is ", reason, ", skipping test")
		go func() {
			select {
			case <-m.ctx.Done():
				return
			case <-time.After(dependencyWait): //H
			}
			state.mu.Lock()
			task.waits++ //H
			task.cycleID++
			state.priorityQueued = false // H: the retry queues it again; left set, every URL test of it was dropped
			state.mu.Unlock()
			if !m.enqueueTask(task) { //H
				m.abandon(task, errors.New("not ready, and could not be queued again")) //H
			} //H
		}()
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		state.mu.Lock()
		worked := state.workedLocked()                                 //H
		known, knownFromCache := state.history.Delay, state.from_cache //H
		state.mu.Unlock()
		m.logger.Info("MONITORING test ", task.outboundTag, ": ", task.reason, testKind(task, known, knownFromCache))       //H
		interim := func(history adapter.URLTestHistory, tentative bool) { m.applyInterim(task, state, history, tentative) } //H
		sites, needProof := m.sitesOf(task, state)                                                                          //H: a URL test that answers is not the result yet, see carriesSites
		if len(sites) > 0 {                                                                                                 //H
			interim = tentativeOnly(interim) //H
		} //H
		testedAgain := false //H
	again: //H
		networkSeq := m.networkSeq.Load()
		delay, err := m.tester(m.ctx, task.outboundTag, interim, task.staged, worked)
		for err != nil && m.networkSeq.Load() != networkSeq { //H: a network reset broke the test
			m.logger.Info("outbound ", task.outboundTag, " test broken by a network reset, testing again")
			networkSeq = m.networkSeq.Load()
			select {
			case <-m.ctx.Done():
				return
			case <-time.After(networkResetWait):
			}
			delay, err = m.tester(m.ctx, task.outboundTag, interim, task.staged, worked)
		}
		if err != nil && !testedAgain && m.asksAgain(task, state, worked) { //H: one miss does not close its connections
			testedAgain = true            //H
			if !m.missedOnce(task, err) { //H: closed meanwhile
				return //H
			} //H
			goto again //H
		} //H
		if err != nil && task.needProof && !m.othersAnswer(state) { //H: not this outbound but the network, or the test URL
			m.dropCheck(task, state) //H
			return                   //H
		} //H
		if err == nil && len(sites) > 0 { //H
			delay, err = m.carriesSites(state, delay, sites, needProof) //H
		} //H
		m.settle(task, state, delay, err, worked) //H
	}()
	select {
	case <-m.ctx.Done():
		return
	case <-done:
	case <-time.After(m.testHardLimit(task)): //H: the outbound ignored its deadline; see settleLate
		m.settleLate(task, state)
	}
	state.testEnded() //H

}

// tester runs the URL test. The delay goes to interim as soon as the URL test answers. The IP
// lookup of an outbound that answered runs apart from the test (learnIpInfo): neither the result
// nor the test's worker waits for it. worked says whether the outbound has a working result of
// this run, see stagedURLTest. //H
func (m *OutboundMonitoring) tester(parent context.Context, tag string, interim func(adapter.URLTestHistory, bool), staged bool, worked bool) (adapter.URLTestHistory, error) {
	out, ok := m.reg().outbounds[tag]
	if !ok {
		return adapter.URLTestHistory{Delay: 0}, errors.New("outbound not registered")
	}

	release := adapter.AcquireOutbound(m.ctx, out.outbound) //H: a lazy outbound stays over the test's connections
	defer func() { release() }()                            //H: unless handed to the IP lookup, see learnIpInfo
	testURL := m.currentURL()                               //H: the URLs can be replaced while a test runs
	factor := m.timeoutFactor(out.outbound)                 //H
	if m.testsByConnection(out) {                           //H: only a detour, to a fixed target; see testsByConnection
		return m.connectionTest(parent, tag, out.outbound, testURL, factor*m.urlTestTimeout) //H
	} //H

	var ( //H
		delay uint16
		err   error
	)
	if staged { //H
		delay, err = m.stagedURLTest(parent, testURL, out.outbound, interim, worked)
	} else {
		ctx, cancel := context.WithTimeout(parent, factor*m.urlTestTimeout) //H
		defer cancel()
		delay, err = urltest.URLTest(ctx, testURL, out.outbound)
	}

	his := adapter.URLTestHistory{
		Time:  time.Now(),
		Delay: delay,
	}
	if err != nil || delay >= TimeoutDelay {
		his.Delay = TimeoutDelay
		m.logger.Warn("MONITORING result ", tag, ": failed: ", err) //H
		return his, err
	}
	select {
	case <-parent.Done():
		return his, parent.Err()
	default:
	}
	out.mu.Lock() //H: results of other tests of this outbound are stored meanwhile
	known := out.history
	out.mu.Unlock()
	his.Jitter = known.Jitter //H: until measured again below
	if interim != nil {       //H
		interim(his, false)
	}
	if m.verifyIPv6 && m.ipv6Due(tag, known) { //H: once per run, again once a "no IPv6" is forgotten
		his.IPv6 = m.verifyIPv6Of(parent, out, testURL) //H
	} //H
	if m.measures().jitter { //H
		his.Jitter = m.measureJitterOf(parent, out, testURL, known.Jitter) //H
		m.logger.Info("MONITORING jitter ", tag, ": ", his.Jitter, " ms")  //H
	} //H
	// H: the lookup goes on apart from the test, holding the outbound in the test's place; see h_exit_ipinfo.go
	m.learnIpInfo(tag, out, known.IpInfo == nil || known.IpInfoFromCache, release) //H
	release = func() {}                                                            //H
	m.logger.Info("MONITORING result ", tag, ": ", his.Delay, " ms")               //H
	return his, nil
}

func (m *OutboundMonitoring) startCycleOnce() bool {
	return m.startCycle(false) //H
}

func (m *OutboundMonitoring) startCycle(periodic bool) bool { //H
	if !m.cycleRunning.CompareAndSwap(false, true) {
		return false
	}
	m.periodicCycle.Store(periodic)  //H
	m.cycleStarted.Store(time.Now()) //H
	go func() {
		defer m.endCycle() //H: tells the groups, which held their selection during it
		m.logger.Info("starting regular outbound monitoring cycle")
		worked := m.runCycle()         //H
		for m.cycleAgain.Swap(false) { // periodicCycle is already false: retestAll cleared it
			m.logger.Info("running the monitoring cycle again: outbounds were marked for a new test during it") //H: a network change or jitter turned on
			worked = m.runCycle() || worked                                                                     //H
		}
		for worked { //H: before the groups take the cycle's results
			m.checkTransfers()          //H
			worked = m.runCyclesAgain() //H: marked during the check, see runCyclesAgain
		} //H
	}()
	return true
}

func (m *OutboundMonitoring) runCycle() (worked bool) { //H: whether an outbound answered
	cycleID := m.cycleSeq.Add(1)
	tags := m.collectCycleTargets()
	m.logger.Info("MONITORING cycle ", cycleID, " starts: ", len(tags), " outbounds due (periodic: ", m.periodicCycle.Load(), ")") //H
	defer m.logger.Info("MONITORING cycle ", cycleID, " ends")                                                                     //H

	if len(tags) == 0 {
		return
	}
	defer func() {
		if m.cacheDirty.Swap(false) {
			m.saveHistory()
		}
	}()

	list := m.urls.Load() //H: one list for the cycle; a hot reload may replace it meanwhile, see SetURLs
	urls := *list         //H
	first := m.currentLinkIndex.Load()
	for idx := range urls {
		outcomes := m.runStage(cycleID, tags)
		success := 0
		for _, result := range outcomes {
			if result.err == nil {
				success++
			}
		}
		if success > 0 || idx == len(urls)-1 {
			worked = success > 0                  //H
			if !worked && m.urls.Load() == list { //H: no URL is better than the one that worked for the outbounds not in this cycle
				m.currentLinkIndex.Store(first)
			}
			return
		}
		m.currentLinkIndex.Store((m.currentLinkIndex.Load() + 1) % uint32(len(urls)))
	}
	return //H
}

func (m *OutboundMonitoring) runStage(cycleID uint64, tags []string) []testOutcome {
	resultCh := make(chan testOutcome, len(tags))

	expected := 0
	reason := fmt.Sprint("cycle ", cycleID) //H
	for _, tag := range tags {
		state := m.getState(tag)
		if state == nil {
			continue
		}

		task := &testTask{
			outboundTag: tag,
			cycleID:     cycleID,
			priority:    false,
			resultCh:    resultCh,
			reason:      reason, //H
		}
		if m.enqueueTask(task) {
			expected++
		}

	}

	results := make([]testOutcome, 0, expected)

	for expected > 0 {
		select {
		case <-m.ctx.Done():
			return results
		case r := <-resultCh:
			results = append(results, r)
			expected--
		}
	}

	return results
}

func (m *OutboundMonitoring) enqueueTask(task *testTask) bool {

	select {
	case <-m.ctx.Done():
		return false
	default:
	}
	state, ok := m.reg().outbounds[task.outboundTag]
	if !ok {
		return false
	}
	state.mu.Lock()
	defer state.mu.Unlock()

	if task.priority {
		if state.priorityQueued {
			return false
		}
		state.priorityQueued = true
	} else if state.enqueuedCycle == task.cycleID { //H
		return false
	}
	if task.priority {
		// H: asked for, so run now, beside the cycle's tests, not behind them: the workers may all
		// be busy with a cycle of timeouts for seconds
		go m.executeTask(task)
		return true
	}
	select {
	case m.normalQueue <- task: // the worker that takes it waits for state.mu
		state.enqueuedCycle = task.cycleID //H: only what is queued is marked: marked while the queue was full, it was in no later cycle
		state.queued = true                //H
		return true
	default:
		if task.waits > 0 { //H: a retry, still marked by its first turn
			state.queued, state.enqueuedCycle = false, 0 //H
		} //H
		return false
	}
}

func (m *OutboundMonitoring) applyResult(outcome testOutcome) *adapter.URLTestHistory {
	select {
	case <-m.ctx.Done():
		return nil
	default:
	}
	state, ok := m.reg().outbounds[outcome.outboundTag]
	if !ok {
		return nil
	}
	state.mu.Lock()
	defer state.mu.Unlock()

	state.queued = false
	state.priorityQueued = false
	state.enqueuedCycle = 0
	state.invalid = outcome.err != nil
	state.lastURL = outcome.url
	if (outcome.history.Delay != state.history.Delay) || state.history.IpInfo == nil || (outcome.history.IpInfo != nil) {
		m.cacheDirty.Store(true)
	}
	if outcome.err == nil && outcome.history.Delay > 0 && outcome.history.Delay < TimeoutDelay { //H
		state.history.LastGood = outcome.history.Delay //H
		state.wayRetests = 0                           //H
	} //H
	state.history.Delay = outcome.history.Delay
	state.history.Time = outcome.history.Time
	if outcome.err == nil { //H: a failed test measured no jitter; the member is down anyway
		state.history.Jitter = outcome.history.Jitter //H
	} //H
	state.history.Error = testError(outcome.err) //H
	state.from_cache = false
	state.tentative = false //H
	if outcome.history.IpInfo != nil {
		state.history.IpInfo = outcome.history.IpInfo
		state.history.IpInfoFromCache = false //H
	}
	if outcome.history.IPv6 != nil { //H: verified at this test
		state.history.IPv6 = outcome.history.IPv6                //H
		state.history.IPv6FromCache = false                      //H
		m.cacheDirty.Store(true)                                 //H
		m.recordIPv6(outcome.outboundTag, *outcome.history.IPv6) //H
	} //H
	m.storeHistory(outcome.outboundTag, state.history) //H: a copy, see h_store_history.go

	m.emitGroupEvent(state.groupTags)
	return &state.history
}

func mergeIpInfo(old, new *ipinfo.IpInfo) *ipinfo.IpInfo {
	if old == nil {
		return new
	}
	if new == nil {
		return old
	}
	new2 := *new // copy
	if new2.CountryCode == "" {
		new2.CountryCode = old.CountryCode
	}
	if new2.Org == "" {
		new2.Org = old.Org
	}
	return &new2
}

func (m *OutboundMonitoring) collectCycleTargets() []string {

	registry := m.reg()                                //H
	tags := make([]string, 0, len(registry.outbounds)) //H

	results := make(map[string]*topPing, len(registry.outbounds)) //H

	for _, tag := range registry.order { //H: in the order of the config: the first members of a subscription are tested first, not those a map happens to put first
		state := registry.outbounds[tag]       //H
		if _, ok := registry.groups[tag]; ok { //H
			continue
		}
		if m.parked(tag, state) && !m.carriesConnections(tag) { //H: tested when it is taken out of rest; one that still carries connections in every cycle, see h_carrying.go
			continue //H
		} //H
		state.mu.Lock()
		if state.testing || state.queued || state.priorityQueued {
			state.mu.Unlock()
			continue
		}
		if state.invalid || m.due(state.history.Time) { //H
			tags = append(tags, tag)
			results[tag] = lastPing(&state.history) //H
		}
		state.mu.Unlock()
	}

	return testOrder(tags, results) //H
}

func (m *OutboundMonitoring) Touch() {
	m.access.Lock()
	defer m.access.Unlock()
	if !m.started || m.closed { //H
		return
	}
	if !m.lastActive.Load().IsZero() && (m.mainTicker == nil || m.unused()) { //H: keep top rested meanwhile; not at the start
		defer func() { go m.keepTopWoken() }() //H
	} //H
	if m.mainTicker != nil {
		m.lastActive.Store(time.Now())
		return
	}
	m.startTimerWorkers()

}

func (m *OutboundMonitoring) emitGroupEvent(groupTags []string) {
	for _, groupTag := range groupTags {
		grp, ok := m.reg().groups[groupTag]
		if !ok || grp.observer == nil {
			continue
		}

		select {
		case grp.notifyCh <- struct{}{}:
		default:
		}
	}
}

func (m *OutboundMonitoring) emitGroupEventThrottled(groupTag string, since time.Time) {
	m.publishGroupEvent(groupTag, since, false)
}

func (m *OutboundMonitoring) emitGroupEventPriority(groupTag string, since time.Time) {
	m.publishGroupEvent(groupTag, since, true)
}

func (m *OutboundMonitoring) publishGroupEvent(groupTag string, since time.Time, priority bool) {
	grp, ok := m.reg().groups[groupTag]
	if !ok || grp.observer == nil {
		return
	}
	grp.observer.Publish(GroupEvent{
		GroupTag: groupTag,
		From:     since,
		To:       time.Now(),
		Priority: priority,
	})
}

// func (m *OutboundMonitoring) OutboundsHistories() map[string]adapter.URLTestHistory {

//		histories := make(map[string]adapter.URLTestHistory)
//		outbounds := m.reg().outbounds
//		for outboundTag, state := range outbounds {
//			state.mu.Lock()
//			histories[outboundTag] = state.history
//			state.mu.Unlock()
//		}
//		return histories
//	}
//
// dependenciesReady reports whether every detour of outbound is usable for a URL test. //H
func (m *OutboundMonitoring) dependenciesReady(state *outboundState) bool {
	if state == nil || len(state.dependencies) == 0 {
		return true
	}
	for _, dep := range state.dependencies {
		if !m.detourReady(state.outbound.Tag(), dep) {
			return false
		}
	}
	return true
}

// detourReady reports whether a test of self through the detour tag measures something: the
// outbound the detour leads to (the selected member, for a group) is connected, has a result of
// this run and is not being tested again. Before that, a test of self fails, or measures the path
// that is about to change, and so does its IP information. //H
func (m *OutboundMonitoring) detourReady(self, tag string) bool {
	reg := m.reg()
	for range 8 { // a group leads to its selected member, which may be a group too
		state, ok := reg.outbounds[tag]
		if !ok || tag == self {
			return true
		}
		grp, isGroup := reg.groups[tag]
		if !isGroup {
			return adapter.IsReady(state.outbound) && state.tested()
		}
		next := RealTag(state.outbound)
		if next == "" || next == tag {
			// nothing selected yet: any member that was tested
			for member := range grp.outbounds {
				if memberState, ok := reg.outbounds[member]; ok && memberState.tested() {
					return true
				}
			}
			return false
		}
		tag = next
	}
	return true
}

// tested reports whether the outbound has a result of this run, and is not being tested again. //H
func (s *outboundState) tested() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.from_cache && s.history.Delay != 0 && !s.testing && !s.queued && !s.priorityQueued
}

// retestDependents tests again the outbounds that dial through tag, also through a group, and
// were tested while tag did not work: their result and IP were measured through a detour that did
// not work. Those not tested yet are tested anyway, once tag has a result. //H
func (m *OutboundMonitoring) retestDependents(tag string, visited map[string]bool) {
	state := m.getState(tag)
	if state == nil || visited[tag] {
		return
	}
	visited[tag] = true
	inUse := m.selections() //H
	for _, dependent := range state.dependenciesInverse {
		if _, isGroup := m.reg().groups[dependent]; isGroup {
			if m.groupUses(dependent, tag) { //H: what goes through the group was measured through tag only if it uses tag
				m.retestDependents(dependent, visited)
			} //H
			continue
		}
		dependentState := m.getState(dependent)
		if dependentState == nil {
			continue
		}
		dependentState.mu.Lock()
		tested := !dependentState.from_cache && dependentState.history.Delay != 0
		dependentState.mu.Unlock()
		if tested {
			m.testDependent(dependent, inUse, "measured through "+tag+", which works again") //H
		}
	}
}

func RealTag(detour adapter.Outbound) string {
	if group, isGroup := detour.(adapter.OutboundGroup); isGroup {
		if selected := group.Selected(N.NetworkTCP); selected != nil {
			return selected.Tag()
		}
	}
	return detour.Tag()
}

func (m *OutboundMonitoring) groupNotifierLoop(grp *groupState) {

	defer m.schedulerWG.Done()

	var (
		timer   *time.Timer
		timerCh <-chan time.Time
		since   time.Time
	)

	for {
		select {
		case <-m.ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return
		case <-grp.notifyCh:
			// if !m.cacheDirty.Load() {
			// 	continue
			// }
			if timer == nil {
				timer = time.NewTimer(m.debounceWindow)
				timerCh = timer.C
			}
		case <-timerCh:
			m.emitGroupEventThrottled(grp.tag, since)
			since = time.Now()
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer = nil
			timerCh = nil
		}
	}
}

func (m *OutboundMonitoring) getState(tag string) *outboundState {
	return m.reg().outbounds[tag]
}

type testTask struct {
	settled     atomic.Bool // H: its result is in, or it was given up on; the other of the two is dropped
	staged      bool        // H: asked for by a tap or a selection: tested in stages, see stagedURLTest
	outboundTag string
	cycleID     uint64
	priority    bool
	resultCh    chan<- testOutcome
	waits       int    // H: times it waited for the outbound or its detour to be ready
	reason      string // H: why the test runs, for the MONITORING log

	sites     []string // H: hosts that failed through it, which must answer too, see h_failure_check.go
	needProof bool     // H: they may be down themselves, see h_failure_proof.go

	workedSince time.Time // H: it is thought to have worked all along since this failed test, see h_way.go
}

type testOutcome struct {
	outboundTag string
	url         string
	history     adapter.URLTestHistory
	err         error
	cycleID     uint64
	priority    bool
}

type outboundState struct {
	mu sync.Mutex

	outbound            adapter.Outbound
	groupTags           []string
	dependenciesInverse []string
	dependencies        []string
	lastURL             string

	invalid        bool
	queued         bool
	priorityQueued bool
	testing        bool
	testDone       chan struct{} // H: closed when the running test is over, see joinRunningTest
	testURL        string        // H: what the running test asks
	enqueuedCycle  uint64
	from_cache     bool
	answeredConn   atomic.Bool              // H: a connection through it was answered since it last failed a test
	failedSites    atomic.Pointer[[]string] // H: the sites it failed a test for, asked for by its next tests, see h_failure_proof.go
	failureChecked time.Time                // H: its last failure check, see testFailing
	// H: history is a staged test's early miss, not a result; confirmed is the last result
	tentative bool
	confirmed adapter.URLTestHistory
	testedAt  time.Time    // H: when its last test ended, see h_retest_gap.go
	waiting   *waitingTest // H: the test failed connections asked for, until its turn
	// H: the tests made since it last answered because something was answered through it, see h_way.go
	wayRetests int //H

	history adapter.URLTestHistory
}

type GroupEvent struct {
	GroupTag string
	From     time.Time
	To       time.Time
	// Priority is set for selection changes so OutboundsInfo can bypass its debounce.
	Priority bool
}

type groupState struct {
	tag       string
	outbounds map[string]struct{}

	observer  *Broadcaster[GroupEvent]
	notifyCh  chan struct{}
	bestDelay uint16
}

type History struct {
	OutboundData map[string]*adapter.URLTestHistory `json:"outbound_data"`
}

func (m *OutboundMonitoring) saveHistory() error {
	if m.cache == nil {
		return nil
	}
	outbounds := m.reg().outbounds //H
	history := &History{
		OutboundData: make(map[string]*adapter.URLTestHistory, len(outbounds)), //H
	}
	for tag, state := range outbounds { //H
		state.mu.Lock()
		h := state.history
		state.mu.Unlock()
		history.OutboundData[tag] = &h
	}
	history.OutboundData = savedResults(history.OutboundData) //H: of an encrypted profile, without its servers
	m.remembered.putInto(history.OutboundData)                //H
	content, err := json.Marshal(history)
	if err != nil {
		m.logger.Error("failed to marshal outbound monitoring history: ", err)
		return err
	}
	m.cache.SaveBinary("outbound_monitoring_history", &adapter.SavedBinary{
		LastUpdated: time.Now(),
		Content:     content,
	})
	return nil
}
func (m *OutboundMonitoring) loadHistory() *History {
	history := &History{}
	if m.cache == nil {
		return history
	}
	saved := m.cache.LoadBinary("outbound_monitoring_history")
	if saved == nil {
		return history
	}
	err := json.Unmarshal(saved.Content, history)
	if err != nil {
		m.logger.Error("failed to unmarshal outbound monitoring history: ", err)
		return history
	}
	others := make(map[string]adapter.URLTestHistory) //H
	for tag, state := range m.reg().outbounds {       //H: by the outbound, whose result may be saved by its hiddenKey
		if his := takeSaved(history.OutboundData, tag); his != nil { //H
			if _, ok := m.reg().groups[tag]; ok {
				continue
			}
			// H: a cached timeout stays one, so the cycle tests it last (testOrder)
			state.mu.Lock()
			state.history = *his
			markCached(&state.history)    //H
			state.fillRegionFromName(tag) //H: a flag in its name, when the cache has no IP info
			state.from_cache = true
			state.mu.Unlock()
		}
	}
	for tag, his := range history.OutboundData { //H
		if his != nil { //H
			others[tag] = *his //H: of another profile
		} //H
	} //H
	m.remembered.add(others) //H
	return history
}
