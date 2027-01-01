package route

// hIdleCloser is an outbound that closes its idle connections when the device goes to sleep. It asks less than
// adapter.IdleConnectionKeeper: a lazy outbound closes them too, but is not kept track of as the ones are
// whose idle connections are closed while nothing refers to them. It rests by itself, and there are thousands.
type hIdleCloser interface {
	CloseIdleConnections()
}
