// Package pool lends the short-lived buffers of the Sudoku transport. It has the interface of
// mihomo's common/pool, so the code taken from there stays the same, on top of sing's allocator.
package pool

import (
	"bytes"
	"sync"

	"github.com/sagernet/sing/common/buf"
)

// Get returns a slice of size bytes. Unlike buf.Get, it also serves sizes the allocator has no class for.
func Get(size int) []byte {
	if size > buf.MaxPooledBufferSize {
		return make([]byte, size)
	}
	return buf.Get(size)
}

// Put takes back a slice from Get; one the allocator has no class for is left to the collector.
func Put(b []byte) error {
	if cap(b) == 0 {
		return nil
	}
	return buf.Put(b)
}

var buffers = sync.Pool{New: func() any { return new(bytes.Buffer) }}

func GetBuffer() *bytes.Buffer {
	return buffers.Get().(*bytes.Buffer)
}

func PutBuffer(b *bytes.Buffer) {
	b.Reset()
	buffers.Put(b)
}
