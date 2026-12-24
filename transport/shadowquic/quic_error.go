// https://github.com/SagerNet/sing-quic/blob/2c66a5f5ee959edda3bd0b664f7fa927a329ad3c/quic_error.go

package shadowquic

import (
	"errors"
	"io"
	"net"

	quic "github.com/metacubex/jls-quic-go"
)

type quicError struct {
	err   error
	isEOF bool
}

func wrapQUICError(err error) error {
	if err == nil {
		return nil
	}
	var streamErr *quic.StreamError
	if errors.As(err, &streamErr) && streamErr.ErrorCode == 0 { //H: the peer's too
		return &quicError{err: err, isEOF: !streamErr.Remote} //H
	}
	var transportErr *quic.TransportError
	if errors.As(err, &transportErr) && transportErr.ErrorCode == quic.NoError {
		return &quicError{err: err}
	}
	var appErr *quic.ApplicationError
	if errors.As(err, &appErr) && appErr.Remote && appErr.ErrorCode == 0 {
		return &quicError{err: err}
	}
	return err
}

func (e *quicError) Error() string {
	return e.err.Error()
}

func (e *quicError) Unwrap() error {
	return e.err
}

func (e *quicError) Is(target error) bool {
	switch target {
	case net.ErrClosed:
		return true
	case io.EOF:
		return e.isEOF
	}
	return false
}
