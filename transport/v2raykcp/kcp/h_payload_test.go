package kcp

import (
	"bytes"
	"testing"
)

// TestH_PayloadHoldsItsOwnSize: a segment that waits, sent or received, holds about what it carries.
func TestH_PayloadHoldsItsOwnSize(t *testing.T) {
	const size = 1332
	const limit = 2048
	content := bytes.Repeat([]byte("k"), size)

	sent := newPayload(size)
	if _, err := sent.Write(content); err != nil {
		t.Fatal(err)
	}
	if sent.Cap() > limit {
		t.Fatalf("%d bytes to send hold %d", size, sent.Cap())
	}
	segment := &DataSegment{Conv: 1, Number: 7, payload: sent}
	packet := make([]byte, segment.ByteSize())
	segment.Serialize(packet)

	parsed, rest := ReadSegment(packet)
	received, isData := parsed.(*DataSegment)
	if !isData || len(rest) != 0 || !bytes.Equal(received.Data().Bytes(), content) {
		t.Fatal("the segment did not arrive whole")
	}
	if received.Data().Cap() > limit {
		t.Fatalf("%d received bytes hold %d", size, received.Data().Cap())
	}
}
