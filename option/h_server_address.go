package option

// ServerAddress is the address, a domain or an IP, of the server that an outbound or an endpoint
// with these options connects to first: its entry. "" when it has no single fixed server: a
// group, direct, a WireGuard endpoint with several peers, a WARP endpoint whose scanner picks the
// address, a protocol that finds its own way (Psiphon, Tor). //H
func ServerAddress(options any) string {
	switch o := options.(type) {
	case *HLazyOptions: // a lazy one connects where the real one it stands for does
		if o.HeldOptions != nil { // the config's own options
			return ServerAddress(o.HeldOptions)
		}
		return ServerAddress(o.Options)
	case *WireGuardEndpointOptions:
		if len(o.Peers) == 1 {
			return o.Peers[0].Address
		}
		return ""
	case *AwgEndpointOptions:
		if len(o.Peers) == 1 {
			return o.Peers[0].Address
		}
		return ""
	case *LegacyWireGuardOutboundOptions:
		if o.Server == "" && len(o.Peers) == 1 {
			return o.Peers[0].Server
		}
	}
	if wrapper, ok := options.(interface{ TakeServerOptions() ServerOptions }); ok {
		return wrapper.TakeServerOptions().Server
	}
	return ""
}
