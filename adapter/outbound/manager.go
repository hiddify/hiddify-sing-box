package outbound

import (
	"context"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/hiddify/sunset" //H
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

var _ adapter.OutboundManager = (*Manager)(nil)

type Manager struct {
	registry         adapter.OutboundRegistry
	endpoint         adapter.EndpointManager
	defaultReference option.OutboundReference
	references       map[referenceKey]*referenceBinding
	pending          []*referenceBinding
	initialized      bool // H: Initialize ran: sortedOutbounds, which says so upstream, is dropped after the start
	access           sync.RWMutex
	outbounds        []adapter.Outbound
	outboundByTag    map[string]adapter.Outbound
	defaultOutbound  adapter.Outbound
	sortedOutbounds  []adapter.Outbound
	sortedStale      bool              // H: an outbound was added or removed after Initialize, before the start
	scope            *adapter.Scope    // H: where outbounds created by hot reload are started
	unstarted        adapter.Unstarted // H: the outbounds no scope closes
	started          bool

	insecure map[string]string          // H: why each outbound is not secure (option.InsecureReason)
	sunsets  map[string]*sunset.Subject // H: the compatibility paths each outbound may take
	servers  map[string]string          // H: the server each outbound connects to (option.ServerAddress)
}

func NewManager(registry adapter.OutboundRegistry, endpoint adapter.EndpointManager, defaultReference option.OutboundReference) *Manager {
	return &Manager{
		registry:         registry,
		endpoint:         endpoint,
		defaultReference: defaultReference,
		references:       make(map[referenceKey]*referenceBinding),
		outboundByTag:    make(map[string]adapter.Outbound),
		insecure:         make(map[string]string),          //H
		sunsets:          make(map[string]*sunset.Subject), //H
		servers:          make(map[string]string),          //H
	}
}

func (m *Manager) Initialize(defaultOutboundFallback func() (adapter.Outbound, error)) error {
	m.access.Lock()
	defer m.access.Unlock()
	defaultTag := m.defaultReference.Tag
	if len(m.defaultReference.Parameters) > 0 {
		m.registerReference(m.defaultReference, &defaultTag)
	}
	if defaultTag == "" && m.defaultOutbound == nil {
		directOutbound, err := defaultOutboundFallback()
		if err != nil {
			return E.Cause(err, "create direct outbound for fallback")
		}
		m.outbounds = append(m.outbounds, directOutbound)
		m.outboundByTag[directOutbound.Tag()] = directOutbound
		m.defaultOutbound = directOutbound
	}
	if len(m.pending) > 0 {
		m.access.Unlock()         //H: see resolvePending
		err := m.resolvePending() //H
		m.access.Lock()           //H
		if err != nil {
			return err
		}
	}
	if defaultTag != "" && m.defaultOutbound == nil {
		defaultOutbound, loaded := m.lookup(defaultTag)
		if !loaded {
			return E.New("default outbound not found: ", defaultTag)
		}
		m.defaultOutbound = defaultOutbound
	}
	m.initialized = true  //H
	return m.sortLocked() //H
}

// sortLocked orders the outbounds and endpoints by their dependencies; call with access held. //H
func (m *Manager) sortLocked() error {
	sortedOutbounds, err := sortOutbounds(slices.Concat(m.outbounds, common.Map(m.endpoint.Endpoints(), func(it adapter.Endpoint) adapter.Outbound { return it })))
	if err != nil {
		return err
	}
	m.sortedOutbounds = sortedOutbounds
	m.sortedStale = false
	return nil
}

func (m *Manager) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	m.access.Lock()    //H
	m.scope = scope    //H
	if m.sortedStale { // H: outbounds created or removed after Initialize start in order too
		err := m.sortLocked()
		if err != nil {
			m.access.Unlock()
			return err
		}
	}
	sortedOutbounds := m.sortedOutbounds
	m.access.Unlock() //H
	for _, outbound := range sortedOutbounds {
		if endpoint, isEndpoint := outbound.(adapter.Endpoint); isEndpoint {
			if stage == adapter.StartStateStart {
				err := m.endpoint.StartEndpoint(endpoint)
				if err != nil {
					return err
				}
			}
			continue
		}
		lifecycle, isLifecycle := adapter.AsLifecycle(outbound) // H: also closes outbounds that only have Close
		if !isLifecycle {
			continue
		}
		m.unstarted.Remove(outbound) //H: from here on the scope closes it
		name := "outbound/" + outbound.Type() + "[" + outbound.Tag() + "]"
		err := scope.Start(name, lifecycle, stage)
		if err != nil {
			return err
		}
	}
	if stage == adapter.StartStateStarted { //H
		m.access.Lock()
		m.started = true
		m.sortedOutbounds = nil // H: only the start needs the order; kept, it would hold what a hot reload removes
		m.sortedStale = true    // H: and a start after this one sorts again
		m.access.Unlock()
	}
	return nil
}

func sortOutbounds(outbounds []adapter.Outbound) ([]adapter.Outbound, error) {
	sortedOutbounds := make([]adapter.Outbound, 0, len(outbounds))
	sorted := make(map[string]bool)
	for {
		canContinue := false
	sortOne:
		for _, outboundToSort := range outbounds {
			outboundTag := outboundToSort.Tag()
			if sorted[outboundTag] {
				continue
			}
			dependencies := outboundToSort.Dependencies()
			for _, dependency := range dependencies {
				if !sorted[dependency] {
					continue sortOne
				}
			}
			sorted[outboundTag] = true
			canContinue = true
			sortedOutbounds = append(sortedOutbounds, outboundToSort)
		}
		if len(sorted) == len(outbounds) {
			break
		}
		if canContinue {
			continue
		}
		currentOutbound := common.Find(outbounds, func(it adapter.Outbound) bool {
			return !sorted[it.Tag()]
		})
		var lintOutbound func(oTree []string, oCurrent adapter.Outbound) error
		lintOutbound = func(oTree []string, oCurrent adapter.Outbound) error {
			problemOutboundTag := common.Find(oCurrent.Dependencies(), func(it string) bool {
				return !sorted[it]
			})
			if common.Contains(oTree, problemOutboundTag) {
				return E.New("circular outbound dependency: ", strings.Join(oTree, " -> "), " -> ", problemOutboundTag)
			}
			problemOutbound := common.Find(outbounds, func(it adapter.Outbound) bool {
				return it.Tag() == problemOutboundTag
			})
			if problemOutbound == nil {
				return E.New("dependency[", problemOutboundTag, "] not found for outbound[", oCurrent.Tag(), "]")
			}
			return lintOutbound(append(oTree, problemOutboundTag), problemOutbound)
		}
		return nil, lintOutbound([]string{currentOutbound.Tag()}, currentOutbound)
	}
	return sortedOutbounds, nil
}

func (m *Manager) Outbounds() []adapter.Outbound {
	m.access.RLock()
	defer m.access.RUnlock()
	return m.outbounds
}

func (m *Manager) Outbound(tag string) (adapter.Outbound, bool) {
	m.access.RLock()
	defer m.access.RUnlock()
	return m.lookup(tag)
}

func (m *Manager) lookup(tag string) (adapter.Outbound, bool) {
	if outbound, found := m.outboundByTag[tag]; found {
		return outbound, true
	}
	return m.endpoint.Get(tag)
}

func (m *Manager) Default() adapter.Outbound {
	m.access.RLock()
	defer m.access.RUnlock()
	return m.defaultOutbound
}

func (m *Manager) Remove(tag string) error {
	return m.remove(tag, false)
}

// RemoveForReload removes an outbound even while others still depend on it; used by hot reload,
// which recreates those dependents in the same reload. //H
func (m *Manager) RemoveForReload(tag string) error {
	return m.remove(tag, true)
}

func (m *Manager) remove(tag string, ignoreDependents bool) error {
	m.access.Lock()
	outbound, found := m.outboundByTag[tag]
	if !found {
		m.access.Unlock()
		return os.ErrInvalid
	}
	if !ignoreDependents {
		dependBy := m.dependents(tag)
		if len(dependBy) > 0 {
			m.access.Unlock()
			return E.New("outbound[", tag, "] is depended by ", strings.Join(dependBy, ", "))
		}
	}
	delete(m.outboundByTag, tag)
	delete(m.insecure, tag) //H
	delete(m.sunsets, tag)  //H
	delete(m.servers, tag)  //H
	index := slices.Index(m.outbounds, outbound)
	if index == -1 {
		panic("invalid outbound index")
	}
	m.outbounds = slices.Delete(slices.Clone(m.outbounds), index, index+1) // H: never change a slice already handed out
	if m.defaultOutbound == outbound {
		if len(m.outbounds) > 0 {
			m.defaultOutbound = m.outbounds[0]
		} else {
			m.defaultOutbound = nil
		}
	}
	started := m.started
	m.sortedStale = m.sortedStale || !started //H
	m.access.Unlock()
	if started {
		return adapter.CloseLate(m.scope, outbound)
	}
	return nil
}

// dependents lists the outbounds and endpoints that depend on tag. Call with access held.
func (m *Manager) dependents(tag string) []string {
	var dependBy []string
	for _, outbound := range m.outbounds {
		if common.Contains(outbound.Dependencies(), tag) {
			dependBy = append(dependBy, outbound.Tag())
		}
	}
	for _, endpoint := range m.endpoint.Endpoints() {
		if common.Contains(endpoint.Dependencies(), tag) {
			dependBy = append(dependBy, endpoint.Tag())
		}
	}
	return dependBy
}

func (m *Manager) Create(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, inboundType string, options any) error {
	if tag == "" {
		return os.ErrInvalid
	}
	option.MigrateTLSFragment(options)                  //H: a tls_fragment in the tls block applies like the dialer's
	sunsetSubject := sunset.NewSubject()                //H
	ctx = sunset.ContextWithSubject(ctx, sunsetSubject) //H
	outbound, err := m.registry.CreateOutbound(ctx, router, logger, tag, inboundType, options)
	if err != nil {
		return err
	}
	m.access.Lock()
	started := m.started
	m.access.Unlock()
	if !started { //H
		m.unstarted.Add(outbound) //H
	} //H
	if started { // H: hot reload; started outside the lock, as starting may look up other outbounds
		err = adapter.StartLate(m.scope, "outbound/"+outbound.Type()+"["+outbound.Tag()+"]", outbound)
		if err != nil {
			return err
		}
	}
	m.access.Lock()
	existsOutbound, replaced := m.outboundByTag[tag]
	if replaced && !started {
		m.access.Unlock()
		return E.New("duplicate outbound tag: ", tag)
	}
	if replaced {
		existsIndex := slices.Index(m.outbounds, existsOutbound)
		if existsIndex == -1 {
			panic("invalid outbound index")
		}
		// H: the replacement takes the old one's place (callers rely on the order, e.g. the main group
		// comes first); a copy, so a slice already handed out never changes
		m.outbounds = slices.Clone(m.outbounds)
		m.outbounds[existsIndex] = outbound
	} else {
		m.outbounds = append(m.outbounds, outbound)
	}
	m.outboundByTag[tag] = outbound
	m.insecure[tag] = option.InsecureReason(options) //H
	m.sunsets[tag] = sunsetSubject                   //H
	m.servers[tag] = option.ServerAddress(options)   //H
	m.sortedStale = m.sortedStale || !started        //H
	if len(m.defaultReference.Parameters) == 0 && (tag == m.defaultReference.Tag || m.defaultReference.Tag == "" && m.defaultOutbound == nil) || m.defaultOutbound == existsOutbound && replaced {
		m.defaultOutbound = outbound
	}
	m.access.Unlock()
	if replaced {
		err = adapter.CloseLate(m.scope, existsOutbound)
		if err != nil {
			return E.Cause(err, "close outbound/", existsOutbound.Type(), "[", existsOutbound.Tag(), "]")
		}
	}
	return nil
}

// SetDefaultTag changes the default outbound (route.final); used by hot reload. //H
func (m *Manager) SetDefaultTag(tag string) error {
	m.access.Lock()
	m.defaultReference = option.OutboundReference{Tag: tag}
	if tag == "" {
		m.access.Unlock()
		return nil
	}
	outbound, loaded := m.outboundByTag[tag]
	m.access.Unlock()
	if !loaded {
		endpoint, endpointLoaded := m.endpoint.Get(tag)
		if !endpointLoaded {
			return E.New("default outbound not found: ", tag)
		}
		outbound = endpoint
	}
	m.access.Lock()
	m.defaultOutbound = outbound
	m.access.Unlock()
	return nil
}
