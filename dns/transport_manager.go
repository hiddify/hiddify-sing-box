package dns

import (
	"context"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

var _ adapter.DNSTransportManager = (*TransportManager)(nil)

type TransportManager struct {
	registry         adapter.DNSTransportRegistry
	outbound         adapter.OutboundManager
	defaultTag       string
	access           sync.RWMutex
	transports       []adapter.DNSTransport
	transportByTag   map[string]adapter.DNSTransport
	defaultTransport adapter.DNSTransport
	fakeIPTransport  adapter.FakeIPTransport
	sortedTransports []adapter.DNSTransport
	sortedStale      bool           // H: a server was added or removed after Initialize, before the start
	scope            *adapter.Scope // H: where servers created by hot reload are started
	started          bool
}

func NewTransportManager(registry adapter.DNSTransportRegistry, outbound adapter.OutboundManager, defaultTag string) *TransportManager {
	return &TransportManager{
		registry:       registry,
		outbound:       outbound,
		defaultTag:     defaultTag,
		transportByTag: make(map[string]adapter.DNSTransport),
	}
}

func (m *TransportManager) Initialize(defaultTransportFallback func() (adapter.DNSTransport, error)) error {
	m.access.Lock()
	defer m.access.Unlock()
	if m.defaultTag != "" && m.defaultTransport == nil {
		return E.New("default DNS server not found: ", m.defaultTag)
	}
	if m.defaultTransport == nil {
		defaultTransport, err := defaultTransportFallback()
		if err != nil {
			return E.Cause(err, "default DNS server fallback")
		}
		m.transports = append(m.transports, defaultTransport)
		m.transportByTag[defaultTransport.Tag()] = defaultTransport
		m.defaultTransport = defaultTransport
	}
	return m.sortLocked() //H
}

// sortLocked orders the servers by their dependencies; call with access held. //H
func (m *TransportManager) sortLocked() error {
	sortedTransports, err := m.sortTransports(m.transports)
	if err != nil {
		return err
	}
	m.sortedTransports = sortedTransports
	m.sortedStale = false
	return nil
}

func (m *TransportManager) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	m.access.Lock()    //H
	m.scope = scope    //H
	if m.sortedStale { // H: servers created or removed after Initialize start in order too
		err := m.sortLocked()
		if err != nil {
			m.access.Unlock()
			return err
		}
	}
	sortedTransports := m.sortedTransports
	m.access.Unlock() //H
	for _, transport := range sortedTransports {
		name := "dns/" + transport.Type() + "[" + transport.Tag() + "]"
		err := scope.Start(name, transport, stage)
		if err != nil {
			return err
		}
	}
	if stage == adapter.StartStateStarted {
		m.access.Lock()
		m.started = true
		m.sortedTransports = nil // H: only the start needs the order; kept, it would hold what a hot reload removes
		m.sortedStale = true     // H: and a start after this one sorts again
		m.access.Unlock()
	}
	return nil
}

func (m *TransportManager) sortTransports(transports []adapter.DNSTransport) ([]adapter.DNSTransport, error) {
	sortedTransports := make([]adapter.DNSTransport, 0, len(transports))
	sorted := make(map[string]bool)
	for {
		canContinue := false
	sortOne:
		for _, transportToSort := range transports {
			transportTag := transportToSort.Tag()
			if sorted[transportTag] {
				continue
			}
			dependencies := transportToSort.Dependencies()
			for _, dependency := range dependencies {
				if !sorted[dependency] {
					continue sortOne
				}
			}
			sorted[transportTag] = true
			canContinue = true
			sortedTransports = append(sortedTransports, transportToSort)
		}
		if len(sorted) == len(transports) {
			break
		}
		if canContinue {
			continue
		}
		currentTransport := common.Find(transports, func(it adapter.DNSTransport) bool {
			return !sorted[it.Tag()]
		})
		var lintTransport func(oTree []string, oCurrent adapter.DNSTransport) error
		lintTransport = func(oTree []string, oCurrent adapter.DNSTransport) error {
			problemTransportTag := common.Find(oCurrent.Dependencies(), func(it string) bool {
				return !sorted[it]
			})
			if common.Contains(oTree, problemTransportTag) {
				return E.New("circular server dependency: ", strings.Join(oTree, " -> "), " -> ", problemTransportTag)
			}
			problemTransport := m.transportByTag[problemTransportTag]
			if problemTransport == nil {
				return E.New("dependency[", problemTransportTag, "] not found for server[", oCurrent.Tag(), "]")
			}
			return lintTransport(append(oTree, problemTransportTag), problemTransport)
		}
		return nil, lintTransport([]string{currentTransport.Tag()}, currentTransport)
	}
	return sortedTransports, nil
}

func (m *TransportManager) Transports() []adapter.DNSTransport {
	m.access.RLock()
	defer m.access.RUnlock()
	return m.transports
}

func (m *TransportManager) Transport(tag string) (adapter.DNSTransport, bool) {
	m.access.RLock()
	outbound, found := m.transportByTag[tag]
	m.access.RUnlock()
	return outbound, found
}

func (m *TransportManager) Default() adapter.DNSTransport {
	m.access.RLock()
	defer m.access.RUnlock()
	return m.defaultTransport
}

func (m *TransportManager) FakeIP() adapter.FakeIPTransport {
	m.access.RLock()
	defer m.access.RUnlock()
	return m.fakeIPTransport
}

func (m *TransportManager) Remove(tag string) error {
	return m.remove(tag, false)
}

// RemoveForReload removes a server even while others still depend on it; used by hot reload,
// which recreates those dependents in the same reload. //H
func (m *TransportManager) RemoveForReload(tag string) error {
	return m.remove(tag, true)
}

func (m *TransportManager) remove(tag string, ignoreDependents bool) error {
	m.access.Lock()
	transport, found := m.transportByTag[tag]
	if !found {
		m.access.Unlock()
		return os.ErrInvalid
	}
	if !ignoreDependents {
		var dependBy []string
		for _, it := range m.transports {
			if common.Contains(it.Dependencies(), tag) {
				dependBy = append(dependBy, it.Tag())
			}
		}
		if len(dependBy) > 0 {
			m.access.Unlock()
			return E.New("server[", tag, "] is depended by ", strings.Join(dependBy, ", "))
		}
	}
	delete(m.transportByTag, tag)
	index := slices.Index(m.transports, transport)
	if index == -1 {
		panic("invalid transport index")
	}
	m.transports = slices.Delete(slices.Clone(m.transports), index, index+1) // H: never change a slice already handed out
	if m.defaultTransport == transport {
		// H: the default server cannot be fakeip
		m.defaultTransport = common.Find(m.transports, func(it adapter.DNSTransport) bool {
			return it.Type() != C.DNSTypeFakeIP
		})
	}
	if m.fakeIPTransport != nil && adapter.DNSTransport(m.fakeIPTransport) == transport {
		m.fakeIPTransport = nil
	}
	started := m.started
	m.sortedStale = m.sortedStale || !started //H
	m.access.Unlock()
	if started {
		return adapter.CloseLate(m.scope, transport)
	}
	return nil
}

func (m *TransportManager) Create(ctx context.Context, logger log.ContextLogger, tag string, transportType string, options any) error {
	if tag == "" {
		return os.ErrInvalid
	}
	transport, err := m.registry.CreateDNSTransport(ctx, logger, tag, transportType, options)
	if err != nil {
		return err
	}
	m.access.Lock()
	started := m.started
	m.access.Unlock()
	if started { // H: hot reload
		err = adapter.StartLate(m.scope, "dns/"+transport.Type()+"["+transport.Tag()+"]", transport)
		if err != nil {
			return err
		}
	}
	m.access.Lock()
	existsTransport, replaced := m.transportByTag[tag]
	if replaced && !started {
		m.access.Unlock()
		return E.New("duplicate DNS server tag: ", tag)
	}
	if replaced {
		existsIndex := slices.Index(m.transports, existsTransport)
		if existsIndex == -1 {
			panic("invalid transport index")
		}
		// H: the replacement takes the old one's place; a copy, so a slice already handed out never changes
		m.transports = slices.Clone(m.transports)
		m.transports[existsIndex] = transport
		if m.fakeIPTransport != nil && adapter.DNSTransport(m.fakeIPTransport) == existsTransport {
			m.fakeIPTransport = nil
		}
	} else {
		m.transports = append(m.transports, transport)
	}
	m.transportByTag[tag] = transport
	m.sortedStale = m.sortedStale || !started //H
	err = m.setRoles(tag, transport, replaced && m.defaultTransport == existsTransport)
	m.access.Unlock()
	if replaced {
		closeErr := adapter.CloseLate(m.scope, existsTransport)
		if closeErr != nil {
			return E.Cause(closeErr, "close dns/", existsTransport.Type(), "[", existsTransport.Tag(), "]")
		}
	}
	return err
}

// setRoles makes a new server the default or the fakeip server where it should be. Call with access held.
func (m *TransportManager) setRoles(tag string, transport adapter.DNSTransport, replacesDefault bool) error {
	if tag == m.defaultTag || (m.defaultTag == "" && m.defaultTransport == nil) || replacesDefault {
		if transport.Type() == C.DNSTypeFakeIP {
			return E.New("default server cannot be fakeip")
		}
		m.defaultTransport = transport
	}
	if transport.Type() == C.DNSTypeFakeIP {
		if m.fakeIPTransport != nil {
			return E.New("multiple fakeip server are not supported")
		}
		m.fakeIPTransport = transport.(adapter.FakeIPTransport)
	}
	return nil
}

// SetDefaultTag changes the default server (dns.final); used by hot reload. //H
func (m *TransportManager) SetDefaultTag(tag string) error {
	m.access.Lock()
	defer m.access.Unlock()
	m.defaultTag = tag
	if tag == "" {
		return nil
	}
	transport, loaded := m.transportByTag[tag]
	if !loaded {
		return E.New("default DNS server not found: ", tag)
	}
	if transport.Type() == C.DNSTypeFakeIP {
		return E.New("default server cannot be fakeip")
	}
	m.defaultTransport = transport
	return nil
}
