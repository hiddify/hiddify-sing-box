package kcp

import (
	"errors"
	"io"
	"net"
	"sync"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/retry"
)

type SegmentWriter interface {
	Write(seg Segment) error
}

type SimpleSegmentWriter struct {
	sync.Mutex
	buffer *buf.Buffer
	writer io.Writer
}

// MaxMtu is the largest packet: a segment is written into one buffer, and one that did not fit panicked. //H
const MaxMtu = buf.Size //H

func NewSegmentWriter(writer io.Writer) SegmentWriter {
	return &SimpleSegmentWriter{
		writer: writer,
		buffer: buf.New(),
	}
}

func (w *SimpleSegmentWriter) Write(seg Segment) error {
	w.Lock()
	defer w.Unlock()

	w.buffer.Clear()
	rawBytes := w.buffer.Extend(seg.ByteSize())
	seg.Serialize(rawBytes)
	_, err := w.writer.Write(w.buffer.Bytes())
	return err
}

type RetryableWriter struct {
	writer SegmentWriter
}

func NewRetryableWriter(writer SegmentWriter) SegmentWriter {
	return &RetryableWriter{
		writer: writer,
	}
}

func (w *RetryableWriter) Write(seg Segment) error {
	//H: a closed socket stays closed. Each packet of the window waited half a second for it, with the session's
	//H: lock held, so a session that ended with a full window kept it for minutes.
	var closed error
	err := retry.Timed(5, 100).On(func() error {
		err := w.writer.Write(seg)
		if errors.Is(err, net.ErrClosed) {
			closed = err
			return nil
		}
		return err
	})
	if closed != nil {
		return closed
	}
	return err
}
