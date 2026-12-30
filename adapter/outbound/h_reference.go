package outbound

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

// A reference with parameters ({"tag": "wg", "peer": "home"}) is derived from its outbound without m.access: a lazy
// one is created for it, and its own detour may be such a reference too, which binds here in turn. With the lock
// held, that waited for itself and the box never started.

type derivedOutbound struct {
	outbound adapter.Outbound
	base     adapter.Outbound
}

// derive makes the outbound of reference; call without access held.
func (m *Manager) derive(reference option.OutboundReference) (derivedOutbound, error) {
	base, loaded := m.Outbound(reference.Tag)
	if !loaded {
		return derivedOutbound{}, E.New("outbound not found: ", reference.Tag)
	}
	if _, isGroup := base.(adapter.OutboundGroup); isGroup {
		return derivedOutbound{}, E.New("outbound group[", reference.Tag, "] does not support parameters")
	}
	provider, supported := base.(adapter.ParameterizedOutbound)
	if !supported {
		return derivedOutbound{}, E.New("outbound/", base.Type(), "[", reference.Tag, "] does not support parameters")
	}
	outbound, err := provider.DeriveOutbound(reference.Parameters)
	if err != nil {
		return derivedOutbound{}, E.Cause(err, "derive outbound/", base.Type(), "[", reference.Tag, "]")
	}
	if outbound.Tag() == "" {
		return derivedOutbound{}, E.New("empty derived outbound tag for ", reference.Tag)
	}
	return derivedOutbound{outbound, base}, nil
}

// resolvePending resolves the references bound before Initialize, and those that what is created for them binds;
// call without access held.
func (m *Manager) resolvePending() error {
	for {
		m.access.Lock()
		pending := m.pending
		m.pending = nil
		m.access.Unlock()
		if len(pending) == 0 {
			return nil
		}
		made := make([]derivedOutbound, len(pending))
		for i, binding := range pending {
			var err error
			made[i], err = m.derive(binding.reference)
			if err != nil {
				return err
			}
		}
		m.access.Lock()
		err := m.resolveReferences(pending, made)
		m.access.Unlock()
		if err != nil {
			return err
		}
	}
}

// bindLate resolves a reference first named after Initialize; call without access held.
func (m *Manager) bindLate(reference option.OutboundReference) (*referenceBinding, error) {
	made, err := m.derive(reference)
	if err != nil {
		return nil, err
	}
	m.access.Lock()
	defer m.access.Unlock()
	key := referenceKey{reference.Tag, string(reference.Parameters)}
	if binding := m.references[key]; binding != nil { // resolved meanwhile for something else
		return binding, nil
	}
	binding := &referenceBinding{reference: reference}
	err = m.resolveReferences([]*referenceBinding{binding}, []derivedOutbound{made})
	if err != nil {
		return nil, err
	}
	m.references[key] = binding
	m.sortedStale = m.sortedStale || !m.started
	return binding, nil
}
