package mtusearch

import (
	"context"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Prober sends the probes of a tunnel, ICMP echo requests of a given size, as packets of their own next to
// the network stack's, and takes the replies out of the packets the tunnel received. A nil Prober takes none.
type Prober struct {
	id       uint16
	sequence atomic.Uint32
	access   sync.Mutex
	pending  map[uint16]func() // sequence → called when its reply arrives
}

func NewProber() *Prober {
	return &Prober{id: uint16(rand.Uint32()), pending: make(map[uint16]func())}
}

// Filter takes the replies out of bufs, whose packets start at offset.
func (p *Prober) Filter(bufs [][]byte, offset int) [][]byte {
	if p == nil {
		return bufs
	}
	for i, packet := range bufs {
		if p.take(packet[offset:]) {
			kept := make([][]byte, 0, len(bufs)-1)
			kept = append(kept, bufs[:i]...)
			for _, packet := range bufs[i+1:] {
				if !p.take(packet[offset:]) {
					kept = append(kept, packet)
				}
			}
			return kept
		}
	}
	return bufs
}

// take reports an echo reply to a probe, and tells its sender.
func (p *Prober) take(packet []byte) bool {
	var icmp []byte
	switch {
	case len(packet) >= 28 && packet[0]>>4 == 4 && packet[9] == 1: // ICMP
		headerLength := int(packet[0]&0xf) * 4
		if len(packet) < headerLength+8 || packet[headerLength] != 0 { // echo reply
			return false
		}
		icmp = packet[headerLength:]
	case len(packet) >= 48 && packet[0]>>4 == 6 && packet[6] == 58: // ICMPv6
		icmp = packet[40:]
		if icmp[0] != 129 { // echo reply
			return false
		}
	default:
		return false
	}
	if binary.BigEndian.Uint16(icmp[4:]) != p.id {
		return false
	}
	sequence := binary.BigEndian.Uint16(icmp[6:])
	p.access.Lock()
	answered := p.pending[sequence]
	delete(p.pending, sequence)
	p.access.Unlock()
	if answered != nil {
		answered()
	}
	return true
}

// Round gives send an echo request of each size at once, in that order, and returns the largest size
// answered within timeout (0 for none, or when send reports that they did not go out). It returns early once
// the largest one is answered.
func (p *Prober) Round(ctx context.Context, source, target netip.Addr, sizes []int, timeout time.Duration, send func(packets [][]byte) bool) int {
	if len(sizes) == 0 {
		return 0
	}
	var (
		best     atomic.Int32
		largest  = slices.Max(sizes)
		done     = make(chan struct{})
		doneOnce sync.Once
	)
	packets := make([][]byte, 0, len(sizes))
	sequences := make([]uint16, 0, len(sizes))
	p.access.Lock()
	for _, size := range sizes {
		sequence := uint16(p.sequence.Add(1))
		sequences = append(sequences, sequence)
		packets = append(packets, EchoRequest(source, target, p.id, sequence, size))
		p.pending[sequence] = func() {
			for {
				current := best.Load()
				if int32(size) <= current || best.CompareAndSwap(current, int32(size)) {
					break
				}
			}
			if size == largest {
				doneOnce.Do(func() { close(done) })
			}
		}
	}
	p.access.Unlock()
	defer func() {
		p.access.Lock()
		for _, sequence := range sequences {
			delete(p.pending, sequence)
		}
		p.access.Unlock()
	}()
	if !send(packets) {
		return 0
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	case <-ctx.Done():
	}
	return int(best.Load())
}

// EchoRequest is an ICMP (ICMPv6) echo request of size bytes in all, with "don't fragment".
func EchoRequest(source, target netip.Addr, id, sequence uint16, size int) []byte {
	packet := make([]byte, size)
	var icmp []byte
	if source.Is4() {
		packet[0] = 0x45
		binary.BigEndian.PutUint16(packet[2:], uint16(size))
		binary.BigEndian.PutUint16(packet[4:], uint16(rand.Uint32()))
		binary.BigEndian.PutUint16(packet[6:], 0x4000) // don't fragment
		packet[8] = 64
		packet[9] = 1
		copy(packet[12:16], source.AsSlice())
		copy(packet[16:20], target.AsSlice())
		binary.BigEndian.PutUint16(packet[10:], ^checksum(packet[:20], 0))
		icmp = packet[20:]
		icmp[0] = 8
	} else {
		packet[0] = 0x60
		binary.BigEndian.PutUint16(packet[4:], uint16(size-40))
		packet[6] = 58
		packet[7] = 64
		copy(packet[8:24], source.AsSlice())
		copy(packet[24:40], target.AsSlice())
		icmp = packet[40:]
		icmp[0] = 128
	}
	binary.BigEndian.PutUint16(icmp[4:], id)
	binary.BigEndian.PutUint16(icmp[6:], sequence)
	var initial uint32
	if !source.Is4() { // the IPv6 pseudo-header
		initial = uint32(checksum(packet[8:40], uint32(len(icmp))+58))
	}
	binary.BigEndian.PutUint16(icmp[2:], ^checksum(icmp, initial))
	return packet
}

// checksum is the folded one's complement sum of data, added to sum.
func checksum(data []byte, sum uint32) uint16 {
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return uint16(sum)
}
