package constant

// IsDNSTunnel reports whether outbounds of this type carry their traffic inside DNS queries through
// recursive resolvers: some tens of bytes in a query, so a request takes several of them each way.
func IsDNSTunnel(outboundType string) bool {
	switch outboundType {
	case TypeDNSTT, TypeMasterDNS, TypeSoar:
		return true
	}
	return false
}
