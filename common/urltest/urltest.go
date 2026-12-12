package urltest

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/sagernet/sing-anytls"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-mux"
	"github.com/sagernet/sing-snell"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/common/observable"
)

// FailedDelay is stored instead of deleting history when a URL test fails.
// Select must skip this value; adding tolerance in uint16 wraps around.
const FailedDelay uint16 = 65535

type HistoryStorage struct {
	access       sync.RWMutex
	delayHistory map[string]*adapter.URLTestHistory
	updateHooks  []*observable.Subscriber[struct{}]
}

func NewHistoryStorage() *HistoryStorage {
	return &HistoryStorage{
		delayHistory: make(map[string]*adapter.URLTestHistory),
	}
}

func (s *HistoryStorage) AddUpdateHook(hook *observable.Subscriber[struct{}]) {
	s.access.Lock()
	defer s.access.Unlock()
	s.updateHooks = append(s.updateHooks, hook)
}

func (s *HistoryStorage) SetHook(hook *observable.Subscriber[struct{}]) {
	s.AddUpdateHook(hook)
}

func (s *HistoryStorage) NotifyUpdated() {
	s.notifyUpdated() //H: it takes the read lock itself; taking it twice deadlocks with a waiting writer
}

func (s *HistoryStorage) LoadURLTestHistory(tag string) *adapter.URLTestHistory {
	if s == nil {
		return nil
	}
	s.access.RLock()
	defer s.access.RUnlock()
	history := s.delayHistory[tag]
	if history == nil {
		return nil
	}
	snapshot := *history //H: an entry is updated in place (storeLocked); the caller reads its copy without the lock
	return &snapshot
}

func (s *HistoryStorage) DeleteURLTestHistory(tag string) {
	s.StoreURLTestHistory(tag, &adapter.URLTestHistory{
		Delay: FailedDelay,
		Time:  time.Now(),
	})
	// s.access.Lock()
	// // delete(s.delayHistory, tag)
	// s.access.Unlock()
	// s.notifyUpdated()
}

func (s *HistoryStorage) StoreURLTestHistory(tag string, history *adapter.URLTestHistory) *adapter.URLTestHistory {
	s.access.Lock()
	s.storeLocked(tag, history) //H
	history = s.delayHistory[tag]
	s.access.Unlock()
	s.notifyUpdated()
	return history
}

// AddOnlyIpToHistory is a placeholder until per-history IP info (hiddify/ipinfo) lands;
// it currently just ensures a history entry exists without overwriting the delay/time.
func (s *HistoryStorage) AddOnlyIpToHistory(tag string, history *adapter.URLTestHistory) {
	s.access.Lock()
	if _, ok := s.delayHistory[tag]; !ok && history != nil {
		s.delayHistory[tag] = history
	}
	s.access.Unlock()
	s.notifyUpdated()
}

// H: as DeleteURLTestHistory and StoreURLTestHistory: a failed tag keeps an entry with
// FailedDelay, and an entry already stored is updated in place, keeping its IP info.
func (s *HistoryStorage) UpdateURLTestHistory(stored map[string]*adapter.URLTestHistory, deleted []string) {
	s.access.Lock()
	defer s.access.Unlock()
	now := time.Now()
	for _, tag := range deleted {
		s.storeLocked(tag, &adapter.URLTestHistory{Delay: FailedDelay, Time: now})
	}
	for tag, history := range stored {
		s.storeLocked(tag, history)
	}
}

func (s *HistoryStorage) storeLocked(tag string, history *adapter.URLTestHistory) { //H
	if old, ok := s.delayHistory[tag]; ok && history != nil {
		old.Delay = history.Delay
		old.Time = history.Time
	} else {
		s.delayHistory[tag] = history
	}
}

func (s *HistoryStorage) notifyUpdated() {
	s.access.RLock() // H: hooks are added while tests already run
	updateHooks := s.updateHooks
	s.access.RUnlock()
	for _, updateHook := range updateHooks {
		updateHook.Emit(struct{}{})
	}
}

func (s *HistoryStorage) Close() error {
	s.access.Lock()
	defer s.access.Unlock()
	s.updateHooks = nil
	return nil
}

func URLTest(ctx context.Context, link string, detour N.Dialer) (uint16, error) {
	if detour == nil {
		return 0, fmt.Errorf("urltest dialer is nil")
	}
	multiplexOutbound, isMultiplexOutbound := common.Cast[adapter.OutboundWithMultiplex](detour)
	if isMultiplexOutbound && multiplexOutbound.MultiplexEnabled() {
		warmContext := adapter.ContextWithKeepSession(ctx)
		warmContext = mux.ContextWithKeepSession(warmContext)
		warmContext = anytls.ContextWithKeepSession(warmContext)
		warmContext = contextWithQUICKeepSession(warmContext)
		warmContext = snell.ContextWithKeepSession(warmContext)
		_, err := urlTest(warmContext, link, detour)
		if err != nil {
			return 0, err
		}
	}
	return urlTest(ctx, link, detour)
}

func urlTest(ctx context.Context, link string, detour N.Dialer) (t uint16, err error) {
	if link == "" {
		link = "https://www.gstatic.com/generate_204"
	}
	linkURL, err := url.Parse(link)
	if err != nil {
		return
	}
	hostname := linkURL.Hostname()
	port := linkURL.Port()
	if port == "" {
		switch linkURL.Scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}

	start := time.Now()
	instance, err := detour.DialContext(ctx, "tcp", M.ParseSocksaddrHostPortStr(hostname, port))
	if err != nil {
		return
	}
	defer instance.Close()
	if N.NeedHandshakeForWrite(instance) {
		start = time.Now()
	}
	req, err := http.NewRequest(http.MethodGet, link, nil) //H: measure an application-layer HTTP request for Real Delay
	if err != nil {
		return
	}
	select {
	case <-ctx.Done():
		return 0, ctx.Err() //H: a bare return reported a 0 ms success
	default:
	}
	client := http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return instance, nil
			},
			TLSClientConfig: &tls.Config{
				Time:    ntp.TimeFuncFromContext(ctx),
				RootCAs: adapter.RootPoolFromContext(ctx),
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Timeout: C.TCPTimeout,
	}
	defer client.CloseIdleConnections()
	select {
	case <-ctx.Done():
		return 0, ctx.Err() //H: a bare return reported a 0 ms success
	default:
	}
	resp, err := client.Do(req.WithContext(ctx))
	if err != nil {
		return
	}
	if err = hCheckStatus(resp); err != nil { //H: an error page is not a working proxy
		return 0, err //H
	} //H
	reusable := true                    //H
	if IsUnifiedDelayFromContext(ctx) { //H: drain the warm-up body so HTTP/1 can reuse the connection
		reusable, err = hDrainWarmUp(resp) //H
		if err != nil {                    //H
			resp.Body.Close() //H
			return 0, err     //H
		} //H
	} //H
	resp.Body.Close()

	t = hDelay(start) //H: a sub-ms success must not read as 0 (pending/failed)

	if IsUnifiedDelayFromContext(ctx) && reusable { //H: a larger warm-up body closed the connection
		select {
		case <-ctx.Done():
			return 0, ctx.Err() //H: a bare return reported the first request as the result
		default:
		}
		second := time.Now()
		resp, err = client.Do(req.WithContext(ctx)) //H: a cancel did not stop the second request
		if err != nil {
			return
		}
		if err = hCheckStatus(resp); err != nil { //H: the measured request is checked too
			return 0, err //H
		} //H
		resp.Body.Close()
		t = hDelay(second) //H
	}
	return
}
