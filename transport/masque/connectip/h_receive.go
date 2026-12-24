package connectip

import (
	"bufio"
	"context"
	"fmt"
	"io"

	"github.com/sagernet/quic-go/quicvarint"
)

const (
	// hMaxPacketSize is the largest IP packet.
	hMaxPacketSize = 65535
	// hReadBufferSize holds one HTTP/2 DATA frame of the usual largest size.
	hReadBufferSize = 16 << 10
)

// hReceiveError is the error of a read after the stream failed: always a [CloseError], since no
// packet comes after it. The source returns the plain error until its other goroutine has noticed
// that the stream ended, and a caller that goes on after an unknown error logs it many times.
func (c *Conn) hReceiveError(err error) error {
	if cause := context.Cause(c.ctx); cause != nil {
		return cause
	}
	return &CloseError{Remote: true, err: closeCause(err)}
}

// ReceiveDatagram returns the next packet, valid until the next call, after a context ID of 0, which
// this transport does not send.
//
// The source collects a capsule of any announced length in memory, and allocates for every read.
func (s *h2DatagramStream) ReceiveDatagram(context.Context) ([]byte, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if s.hReader == nil {
		s.hReader = bufio.NewReaderSize(s.responseBody, hReadBufferSize)
	}
	for {
		capsuleType, err := quicvarint.Read(s.hReader)
		if err != nil {
			return nil, err
		}
		length, err := quicvarint.Read(s.hReader)
		if err != nil {
			return nil, noEOF(err)
		}
		if capsuleType != h2DatagramCapsuleType {
			if _, err = io.CopyN(io.Discard, s.hReader, int64(length)); err != nil {
				return nil, noEOF(err)
			}
			continue
		}
		if length > hMaxPacketSize {
			return nil, fmt.Errorf("connect-ip: datagram capsule of %d bytes", length)
		}
		size := len(contextIDZero) + int(length)
		if cap(s.hPacket) < size {
			s.hPacket = make([]byte, max(size, 2048))
		}
		packet := s.hPacket[:size]
		copy(packet, contextIDZero)
		if _, err = io.ReadFull(s.hReader, packet[len(contextIDZero):]); err != nil {
			return nil, noEOF(err)
		}
		return packet, nil
	}
}

// noEOF is err, or [io.ErrUnexpectedEOF] when the stream ended inside a capsule.
func noEOF(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}
