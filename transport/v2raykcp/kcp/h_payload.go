package kcp

import "github.com/xtls/xray-core/common/buf"

// newPayload is a buffer for the size bytes a segment carries. Xray takes a buffer of 8 KiB for each,
// while a segment carries no more than the MTU, 1.3 KiB: a full sending window of 2 MiB held 12 MiB, and
// so for each connection, and as much waited to be read on the other side.
func newPayload(size int) *buf.Buffer {
	return buf.NewWithSize(int32(size))
}
