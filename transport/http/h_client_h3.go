//go:build with_quic

package http

import (
	"context"
	"errors"

	"github.com/sagernet/quic-go"
)

// http3RequestDatagramStream is a client's tunnel over HTTP/3: an error that says the server or
// the path is gone is ErrHTTP3Unavailable, so the MASQUE client falls back to HTTP over TCP.
type http3RequestDatagramStream struct {
	datagramStream
}

func (s *http3RequestDatagramStream) wrapError(err error) error {
	if err == nil || s.closed.Load() {
		return err
	}
	var streamError *quic.StreamError
	if errors.As(err, &streamError) && !streamError.Remote {
		return err
	}
	var applicationError *quic.ApplicationError
	if errors.As(err, &applicationError) && !applicationError.Remote {
		return err
	}
	return wrapHTTP3Error(err)
}

func (s *http3RequestDatagramStream) Read(p []byte) (int, error) {
	n, err := s.datagramStream.Read(p)
	return n, s.wrapError(err)
}

func (s *http3RequestDatagramStream) Write(p []byte) (int, error) {
	n, err := s.datagramStream.Write(p)
	return n, s.wrapError(err)
}

func (s *http3RequestDatagramStream) SendDatagram(payload []byte) error {
	err := s.datagramStream.SendDatagram(payload)
	if err == nil || errors.Is(err, ErrDatagramUnsupported) {
		return err
	}
	if _, tooLarge := errors.AsType[*DatagramTooLargeError](err); tooLarge {
		return err
	}
	return s.wrapError(err)
}

func (s *http3RequestDatagramStream) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	datagram, err := s.datagramStream.ReceiveDatagram(ctx)
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return datagram, s.wrapError(err)
}
