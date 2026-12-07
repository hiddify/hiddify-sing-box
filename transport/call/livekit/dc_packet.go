package livekit

import (
	"github.com/pion/datachannel"
)

type DataPacketWrapper struct {
	inner    datachannel.ReadWriteCloser
	kind     int
	identity string // sender identity stamped into each packet (Hiddify)
}

func NewDataPacketWrapper(inner datachannel.ReadWriteCloser, kind int) *DataPacketWrapper {
	return &DataPacketWrapper{inner: inner, kind: kind}
}

// NewDataPacketWrapperWithIdentity stamps the sender identity, which the Bale
// LiveKit SFU requires on user packets. (Hiddify)
func NewDataPacketWrapperWithIdentity(inner datachannel.ReadWriteCloser, kind int, identity string) *DataPacketWrapper {
	return &DataPacketWrapper{inner: inner, kind: kind, identity: identity}
}

func (w *DataPacketWrapper) ReadDataChannel(p []byte) (int, bool, error) {
	buf := make([]byte, len(p))
	for {
		n, isString, err := w.inner.ReadDataChannel(buf)
		if err != nil {
			return 0, false, err
		}
		if n == 0 {
			continue
		}
		payload, ok := DecodeDataPacketUser(buf[:n])
		if !ok || len(payload) == 0 {
			continue
		}
		copied := copy(p, payload)
		return copied, isString, nil
	}
}

func (w *DataPacketWrapper) WriteDataChannel(p []byte, isString bool) (int, error) {
	wire := EncodeDataPacketUserFrom(p, w.kind, w.identity)
	if _, err := w.inner.WriteDataChannel(wire, isString); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *DataPacketWrapper) Read(p []byte) (int, error) {
	n, _, err := w.ReadDataChannel(p)
	return n, err
}

func (w *DataPacketWrapper) Write(p []byte) (int, error) {
	return w.WriteDataChannel(p, false)
}

func (w *DataPacketWrapper) Close() error { return w.inner.Close() }
