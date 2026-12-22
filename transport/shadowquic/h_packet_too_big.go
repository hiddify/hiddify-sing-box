package shadowquic

import (
	"errors"
	"fmt"

	quic "github.com/metacubex/jls-quic-go"
	N "github.com/sagernet/sing/common/network"
)

// packetTooBig marks the error of a packet that does not fit a QUIC datagram as N.ErrPacketTooBig,
// as a socket answers a packet larger than the path takes. ShadowQUIC does not fragment, so such a
// packet is dropped; without the mark the router took the error for a broken connection and closed
// the whole UDP session, a browser's HTTP/3 with it at the first probe of a larger packet.
func packetTooBig(err error) error {
	var tooLarge *quic.DatagramTooLargeError
	if errors.As(err, &tooLarge) {
		return fmt.Errorf("%w: %w", N.ErrPacketTooBig, err)
	}
	return err
}
