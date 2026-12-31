package adapter

// ObservedSite is the destination of a connection as the DialObserver knows it: its host, by the
// name when it is known, so one site behind several addresses is one.
func ObservedSite(metadata *InboundContext) string {
	if metadata.Domain != "" {
		return metadata.Domain
	}
	return metadata.Destination.AddrString()
}

// AnswerObserver is an outbound made for one connection of the router, which wants to know when the
// connection's destination answered: a group that opened it through another member than it chose.
// It must not block.
type AnswerObserver interface {
	ObserveAnswer()
}

// DialObserver hears how the router's connections through an outbound go: err is nil when the
// destination (a host, without its port) answered through the outbound (its first byte came
// back), else why the connection failed: it could not be opened, or the outbound closed it before
// any answer while the app waited. An open alone is not reported: many proxies open at once,
// before their server has seen the request. The outbound monitoring implements it, to mark an
// outbound failed as soon as its connections fail (see option.FailureCheckOptions). It must not
// block: it is called on every connection.
type DialObserver interface {
	ObserveDial(outboundTag string, destination string, err error)
	// ObserveRoute tells the outbound, a group maybe, that the route rules chose for a destination
	// that failed; before the failure itself. It is what the destination may be tried through.
	ObserveRoute(destination string, outboundTag string)
	// ObserveLookupFailure tells that a site's name could not be looked up through outboundTag (a
	// DNS server's detour, a group maybe), with why: no answer came back, as opposed to an answer
	// that the name does not exist. Through an outbound that carries nothing no name is ever
	// resolved, so the apps open no connection that could fail.
	ObserveLookupFailure(outboundTag string, name string, err error)
}

// SiteRouter tells the outbound the route rules choose for a TLS connection to site, a host, from
// the one who asked for its name; not routed when they reject it. The router implements it.
type SiteRouter interface {
	SiteOutbound(site string, from *InboundContext) (outboundTag string, routed bool)
}
