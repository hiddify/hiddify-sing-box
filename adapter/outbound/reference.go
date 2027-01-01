package outbound

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

type referenceKey struct {
	tag        string
	parameters string
}

type referenceBinding struct {
	reference option.OutboundReference
	targets   []*string
	resolved  string
}

func (m *Manager) BindReference(reference option.OutboundReference, tag *string) error {
	if len(reference.Parameters) == 0 {
		if tag != nil {
			*tag = reference.Tag
		}
		return nil
	}
	m.access.Lock()
	if !m.initialized { //H: was m.sortedOutbounds == nil
		defer m.access.Unlock() //H
		m.registerReference(reference, tag)
		return nil
	}
	binding := m.references[referenceKey{reference.Tag, string(reference.Parameters)}]
	m.access.Unlock()   //H: was deferred
	if binding == nil { //H: of something created late (a lazy outbound, a WARP tunnel): upstream refuses it
		var err error                        //H
		binding, err = m.bindLate(reference) //H
		if err != nil {                      //H
			return err //H
		} //H
	}
	if tag != nil {
		*tag = binding.resolved
	}
	return nil
}

func (m *Manager) registerReference(reference option.OutboundReference, tag *string) {
	key := referenceKey{reference.Tag, string(reference.Parameters)}
	binding := m.references[key]
	if binding == nil {
		binding = &referenceBinding{reference: reference}
		m.references[key] = binding
		m.pending = append(m.pending, binding)
	}
	if tag != nil {
		if binding.resolved != "" { //H: named again by what was created for another reference
			*tag = binding.resolved //H
			return                  //H
		} //H
		binding.targets = append(binding.targets, tag)
	}
}

// resolveReferences registers what derive made of the references of pending; call with access held. //H
func (m *Manager) resolveReferences(pending []*referenceBinding, made []derivedOutbound) error { //H
	derived := make([]adapter.Outbound, 0, len(pending)) //H
	names := make(map[string]bool, len(pending))         //H
	for i, binding := range pending {                    //H
		outbound, base := made[i].outbound, made[i].base //H
		tag := outbound.Tag()
		if outbound != base && tag != base.Tag() { //H: a lazy base gives itself, not its wrapper
			if _, exists := m.outboundByTag[tag]; exists || names[tag] {
				return E.New("duplicate derived outbound tag: ", tag)
			}
			derived = append(derived, outbound)
		}
		names[tag] = true
		binding.resolved = tag
		for _, target := range binding.targets {
			*target = tag
		}
		binding.targets = nil
	}
	for _, outbound := range m.outbounds {
		group, isGroup := outbound.(adapter.OutboundGroup)
		if !isGroup {
			continue
		}
		seen := make(map[string]bool)
		for _, tag := range group.All() {
			if !names[tag] {
				continue
			}
			if seen[tag] {
				return E.New("duplicate tag in outbound group[", group.Tag(), "]: ", tag)
			}
			seen[tag] = true
		}
	}
	for _, outbound := range derived {
		m.outbounds = append(m.outbounds, outbound)
		m.outboundByTag[outbound.Tag()] = outbound
	}
	return nil
}

// HasDerived reports whether a reference with parameters was resolved. //H
func (m *Manager) HasDerived() bool {
	m.access.RLock()
	defer m.access.RUnlock()
	return len(m.references) > 0
}
