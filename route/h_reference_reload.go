package route

import "github.com/sagernet/sing-box/option"

// H: the reference manager after a hot reload.

// Reload makes the manager follow the options a hot reload applied, and look again at what is
// referenced. It reads the rules, the DNS rules and each outbound's resolver from the options it
// was created with: left as they were, an outbound that only a new rule routes to counted as
// unreferenced, so its idle connections were closed after every use, and the manager kept the
// outbounds and DNS servers the reload had closed until something else made it look again.
func (m *ReferenceManager) Reload(options option.Options) {
	fresh := NewReferenceManager(m.ctx, m.logger, options)
	m.hOptionsAccess.Lock()
	m.rules, m.dnsRules = fresh.rules, fresh.dnsRules
	m.staticOutbounds, m.staticTransports = fresh.staticOutbounds, fresh.staticTransports
	m.domainResolvers = fresh.domainResolvers
	m.hOptionsAccess.Unlock()
	if m.subscriber != nil { // nil until the box has started
		m.subscriber.Emit(struct{}{})
	}
}
