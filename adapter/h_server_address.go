package adapter

// ServerAddresser is an outbound or endpoint manager that remembers, from the options each
// outbound was created with, the address of the server it connects to (option.ServerAddress). //H
type ServerAddresser interface {
	// ServerAddress is the server's domain or IP, or "" for a tag without a single fixed server,
	// or one it does not know.
	ServerAddress(tag string) string
}

// ServerAddress is the address of the server that the outbound or endpoint tagged tag connects
// to first, its entry: a domain or an IP, "" when it has none.
func ServerAddress(manager OutboundManager, tag string) string {
	if addresser, ok := manager.(ServerAddresser); ok {
		return addresser.ServerAddress(tag)
	}
	return ""
}
