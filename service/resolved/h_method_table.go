//go:build linux

package resolved

// methodTable lists the D-Bus methods of resolve1Manager by name. dbus.Conn.Export finds them by
// reflection, and one reflected method lookup anywhere makes the Go linker keep every exported
// method of the whole program: megabytes that nothing calls.
func (t *resolve1Manager) methodTable() map[string]any {
	return map[string]any{
		"ResolveHostname":                   t.ResolveHostname,
		"ResolveAddress":                    t.ResolveAddress,
		"ResolveRecord":                     t.ResolveRecord,
		"ResolveService":                    t.ResolveService,
		"SetLinkDNS":                        t.SetLinkDNS,
		"SetLinkDNSEx":                      t.SetLinkDNSEx,
		"SetLinkDomains":                    t.SetLinkDomains,
		"SetLinkDefaultRoute":               t.SetLinkDefaultRoute,
		"SetLinkLLMNR":                      t.SetLinkLLMNR,
		"SetLinkMulticastDNS":               t.SetLinkMulticastDNS,
		"SetLinkDNSOverTLS":                 t.SetLinkDNSOverTLS,
		"SetLinkDNSSEC":                     t.SetLinkDNSSEC,
		"SetLinkDNSSECNegativeTrustAnchors": t.SetLinkDNSSECNegativeTrustAnchors,
		"RevertLink":                        t.RevertLink,
		"RegisterService":                   t.RegisterService,
		"ResetStatistics":                   t.ResetStatistics,
		"FlushCaches":                       t.FlushCaches,
		"ResetServerFeatures":               t.ResetServerFeatures,
	}
}
