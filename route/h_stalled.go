package route

import (
	"cmp"
	"io"
	"net"
	"slices"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

// A stalled connection is one whose app does not take what was downloaded for it: the copy to the
// app is held in one write. What the server still sends waits in the outbound's receive window, up
// to megabytes for each connection, whatever the protocol. A paused video does this and is no
// fault, so such a connection is only closed when the process runs out of memory, before the OOM
// killer resets every connection there is.

// hStallWriter is the app's side of a download copy, and knows since when a write is held. It hides
// what is under it from the copy, which would go around it otherwise.
type hStallWriter struct {
	writer N.ExtendedWriter
	since  atomic.Int64 // when the write under way began, in Unix nanoseconds; 0 for none
	conn   net.Conn     // to the app
	remote net.Conn
}

func (w *hStallWriter) Write(p []byte) (int, error) {
	w.since.Store(time.Now().UnixNano())
	defer w.since.Store(0)
	return w.writer.Write(p)
}

func (w *hStallWriter) WriteBuffer(buffer *buf.Buffer) error {
	w.since.Store(time.Now().UnixNano())
	defer w.since.Store(0)
	return w.writer.WriteBuffer(buffer)
}

// Upstream is for the headroom; without WriterReplaceable no copy writes past this writer.
func (w *hStallWriter) Upstream() any { return w.writer }

// WatchStalledConnections makes the connections from now on known to CloseStalledConnections. The
// OOM killer asks for it, in low-memory mode only: a watched copy can not be left to the kernel.
func (m *ConnectionManager) WatchStalledConnections() {
	m.hStallWatch.Store(true)
}

// hCopyToApp copies a download to the app.
func (m *ConnectionManager) hCopyToApp(conn net.Conn, remote net.Conn) error {
	var destination io.Writer = conn
	if m.hStallWatch.Load() {
		writer := &hStallWriter{writer: bufio.NewExtendedWriter(conn), conn: conn, remote: remote}
		m.hStallWriters.Store(writer, struct{}{})
		defer m.hStallWriters.Delete(writer)
		destination = writer
	}
	return common.Error(bufio.CopyWithIncreateBuffer(destination, remote, bufio.DefaultIncreaseBufferAfter, bufio.DefaultBatchSize))
}

// hResetOnClose makes the Close of conn a reset, where conn is one that can.
func hResetOnClose(conn net.Conn) {
	if lingerer, ok := common.Cast[interface{ SetLinger(sec int) error }](conn); ok {
		_ = lingerer.SetLinger(0)
	}
}

// CloseStalledConnections closes the connections stalled for at least timeout, the longest stalled
// first: half of them, so that one call after another takes the rest only while it is needed. It
// returns how many it closed. The app gets a reset, not an end: it must not take what it has for
// the whole download, and can ask for the rest.
func (m *ConnectionManager) CloseStalledConnections(timeout time.Duration) int {
	type stalled struct {
		*hStallWriter
		since int64
	}
	var found []stalled
	before := time.Now().Add(-timeout).UnixNano()
	m.hStallWriters.Range(func(key, _ any) bool {
		writer := key.(*hStallWriter)
		if since := writer.since.Load(); since != 0 && since <= before {
			found = append(found, stalled{writer, since})
		}
		return true
	})
	slices.SortFunc(found, func(a, b stalled) int { return cmp.Compare(a.since, b.since) })
	found = found[:(len(found)+1)/2]
	for _, it := range found {
		m.hStallWriters.Delete(it.hStallWriter) // not found again while its copy ends
		hResetOnClose(it.conn)
		common.Close(it.remote, it.conn)
	}
	return len(found)
}
