package decoy222

import "net"

// EmbedTarget is a connection that sends the decoy its TLS client puts inside the ClientHello.
type EmbedTarget interface {
	// DecoyName is the server name the decoy has.
	DecoyName() string
	// SetDecoy tells which bytes of the ClientHello are the decoy.
	SetDecoy(hello []byte)
}

// DecoyCarrier is a layer that passes what is written on unchanged.
type DecoyCarrier interface {
	DecoyCarrier() net.Conn
}

// FindEmbedTarget returns the embed connection a TLS client on conn writes to, nil without one.
func FindEmbedTarget(conn net.Conn) EmbedTarget {
	target, _ := FindLayer[EmbedTarget](conn)
	return target
}

// FindLayer returns the first layer of conn that is a T, looking under the final masks.
func FindLayer[T any](conn net.Conn) (T, bool) {
	for {
		switch layer := conn.(type) {
		case T:
			return layer, true
		case DecoyCarrier:
			conn = layer.DecoyCarrier()
		case interface{ RawConn() net.Conn }: // Xray's masks
			conn = layer.RawConn()
		default:
			var none T
			return none, false
		}
	}
}
