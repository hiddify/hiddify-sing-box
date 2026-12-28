package mend

import (
	"encoding/binary"
	"math"
	"math/rand/v2"
	"net"
	"sync"
	"time"
)

const (
	tailWait  = 3 * time.Millisecond // after the last packet, before the repairs of what no repair covers yet
	rateFloor = 0.01                 // repairs for each packet when nothing is lost
	rateMost  = 1.5
	windowMin = 16

	startLoss     = 0.05 // assumed until the receiver tells
	lostForGoodOK = 0.001
)

var epoch = time.Now()

var packets = sync.Pool{New: func() any { return new([maxWire]byte) }}

// sending is one direction of a session, at its sender.
type sending struct {
	conn    *Conn
	to      net.Addr
	sealer  *sealer
	touched time.Time

	access    sync.Mutex
	window    [windowMax]*symbol
	next      uint32 // the number of the next packet
	credit    float64
	uncovered int // packets since the last repair
	last      time.Time
	timer     *time.Timer
	armed     bool
	closed    bool

	loss, margin                                      float64
	rate                                              float64
	fedCame, fedMissed, fedLost, fedDelivered         uint32
	reporter, seenCounter                             uint64 // the session of the last report, and its counter
	statPackets, statRepairs, statTail, statLossTimes uint64
}

func newSending(conn *Conn, to net.Addr) *sending {
	s := &sending{conn: conn, to: to, sealer: newSealer(conn.sendKeys), loss: startLoss, margin: 1}
	s.next = rand.Uint32()
	s.setRate()
	return s
}

// setRate is what mends the loss: as many repairs as packets are lost on average, and margin times the spread of that
// in a window.
func (s *sending) setRate() {
	p := min(s.loss, 0.6)
	s.rate = min(rateMost, max(rateFloor, p/(1-p)+s.margin*2*math.Sqrt(p*(1-p)/64)))
}

// covers is how many packets a repair covers: several repairs have to cover each packet.
func (s *sending) covers() int {
	return min(windowMax, max(windowMin, int(4/s.rate)))
}

func (s *sending) send(channel byte, payload []byte) error {
	packet := packets.Get().(*[maxWire]byte)
	defer packets.Put(packet)
	binary.BigEndian.PutUint16(packet[headerSize:], uint16(time.Since(epoch).Milliseconds()))
	packet[headerSize+timeSize] = channel
	n := timeSize + 1 + copy(packet[headerSize+timeSize+1:], payload)
	s.access.Lock()
	defer s.access.Unlock()
	number := s.next
	s.next++
	slot := &s.window[number%windowMax]
	if *slot == nil {
		*slot = newSymbol()
	}
	(*slot).set(packet[headerSize+timeSize : headerSize+n])
	s.uncovered++
	s.statPackets++
	_, err := s.conn.PacketConn.WriteTo(s.sealer.seal(packet[:headerSize+n], kindData, number), s.to)
	s.last = time.Now()
	s.touched = s.last
	for s.credit += s.rate; s.credit >= 1; s.credit-- {
		s.repair(s.covers())
	}
	if !s.armed && s.uncovered > 0 && !s.closed {
		s.armed = true
		if s.timer == nil {
			s.timer = time.AfterFunc(tailWait, s.tail)
		} else {
			s.timer.Reset(tailWait)
		}
	}
	return err
}

// repair sends a combination of the last count packets. s.access is held.
func (s *sending) repair(count int) {
	first := s.next - uint32(count)
	for count > 1 && s.window[first%windowMax] == nil { // the session is young
		first++
		count--
	}
	sum := newSymbol()
	sum.size = 0
	seed := uint16(rand.Uint32())
	for number := first; number != s.next; number++ {
		sum.add(coefficient(seed, number), s.window[number%windowMax])
	}
	packet := packets.Get().(*[maxWire]byte)
	body := packet[headerSize:]
	body[0] = byte(count)
	binary.BigEndian.PutUint16(body[1:], seed)
	n := copy(body[repairHead:], sum.data[:sum.size])
	sum.free()
	_, _ = s.conn.PacketConn.WriteTo(s.sealer.seal(packet[:headerSize+repairHead+n], kindRepair, first), s.to)
	packets.Put(packet)
	s.uncovered = 0
	s.statRepairs++
}

// tail covers the last packets of a burst, which no later repair does.
func (s *sending) tail() {
	s.access.Lock()
	defer s.access.Unlock()
	if s.closed || s.uncovered == 0 {
		s.armed = false
		return
	}
	if wait := tailWait - time.Since(s.last); wait > 0 {
		s.timer.Reset(wait)
		return
	}
	s.armed = false
	covered := s.uncovered
	for range tailRepairs(covered, s.loss) {
		s.repair(min(windowMax, max(covered, windowMin)))
		s.statTail++
	}
	s.uncovered = 0
	s.credit = 0
}

// tailRepairs is how many repairs leave fewer than 2 in 1000 of count packets unmended, up to 4 and a third.
func tailRepairs(count int, loss float64) int {
	if loss < 0.0005 {
		return 0
	}
	most := 4 + count/3
	for repairs := 1; repairs < most; repairs++ {
		if tooMany(count+repairs, repairs, loss) < 0.002 {
			return repairs
		}
	}
	return most
}

// tooMany is the chance that more than allowed of n packets are lost.
func tooMany(n, allowed int, loss float64) float64 {
	term, sum := math.Pow(1-loss, float64(n)), 0.0
	for k := 0; k <= allowed; k++ {
		sum += term
		term *= float64(n-k) / float64(k+1) * loss / (1 - loss)
	}
	return 1 - sum
}

// feedback takes what the receiver tells. reporter is the session the report came in, whose packets counter counts.
func (s *sending) feedback(reporter, counter uint64, body []byte) {
	if len(body) < feedbackSize {
		return
	}
	number := func(at int) uint32 { return binary.BigEndian.Uint32(body[at:]) }
	highest, came, missed, lost, delivered := uint40(body), number(5), number(9), number(13), number(17)
	s.access.Lock()
	defer s.access.Unlock()
	if reporter == s.reporter && counter <= s.seenCounter || highest > s.sealer.counter.Load() {
		return // an old one
	}
	s.reporter, s.seenCounter = reporter, counter
	if int32(came-s.fedCame) < 0 || int32(delivered-s.fedDelivered) < 0 {
		// these two never go down: the other end restarted, or forgot this session, and counts from 0 again
		s.fedCame, s.fedMissed, s.fedLost, s.fedDelivered = 0, 0, 0, 0
	}
	if gone := int32(missed - s.fedMissed); int32(came-s.fedCame)+gone >= 64 {
		seen := int32(came-s.fedCame) + gone
		sample := float64(max(0, gone)) / float64(seen) // late ones are taken back
		weight := 0.1                                   // down
		if sample > s.loss {
			weight = 0.4
		}
		if s.fedCame == 0 {
			weight = 1
		}
		s.loss += (sample - s.loss) * min(1, weight*float64(seen)/256)
		s.fedCame, s.fedMissed = came, missed
	}
	gone := max(0, int32(lost-s.fedLost)) // late ones are taken back here too
	if passed := int32(delivered-s.fedDelivered) + gone; passed > 0 {
		if float64(gone)/float64(passed) > lostForGoodOK+s.loss/50 {
			s.margin = min(4, s.margin*1.3)
		} else {
			s.margin = max(0.5, s.margin*0.98)
		}
	}
	s.fedLost, s.fedDelivered = lost, delivered
	s.setRate()
}

func (s *sending) close() {
	s.access.Lock()
	defer s.access.Unlock()
	s.closed = true
	if s.timer != nil {
		s.timer.Stop()
	}
	for i, packet := range s.window {
		if packet != nil {
			packet.free()
			s.window[i] = nil
		}
	}
}
