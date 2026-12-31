package finalmask

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	tf "github.com/sagernet/sing-box/common/tlsfragment"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/pipe"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

const (
	SNIFragmentType = "sni-fragment"

	defaultSNIFragmentMaxDelay = 150 // milliseconds
	defaultSNIFragmentMaxSplit = 128
)

// SNIFragmentMask writes the TLS ClientHello that opens a connection in small pieces up to the end
// of the server name, and the rest of it in one write. The bytes are not changed: unlike the
// fragment mask, it makes no new TLS records. The pauses between the writes are chosen before the
// first one, and made shorter in proportion when together they are longer than maxDelay. The server
// name is always cut when it has two bytes or more. A first write that is not a complete ClientHello
// with a server name is sent unchanged, and so is everything after the first write.
//
// The strategy is that of SNiBypass Android (https://github.com/mado3ein/SNiBypass-Android); no code
// comes from it.
type SNIFragmentMask struct {
	Length   *Int32Range `json:"length"`   // bytes in a piece, "1-10" when unset
	Delay    Int32Range  `json:"delay"`    // milliseconds between two writes
	MaxDelay int32       `json:"maxDelay"` // milliseconds of all the pauses together
	MaxSplit int32       `json:"maxSplit"` // most pieces up to the end of the server name
}

func (c *SNIFragmentMask) BuildTcpmask() (internet.TCPMask, error) {
	mask := &sniFragmentTcpmask{
		lengthMin: 1, lengthMax: 10,
		delayMin: millis(c.Delay.From), delayMax: millis(c.Delay.To),
		maxDelay: millis(c.MaxDelay),
		maxSplit: int(c.MaxSplit),
	}
	if c.Length != nil {
		mask.lengthMin, mask.lengthMax = int(c.Length.From), int(c.Length.To)
	}
	if mask.lengthMin < 1 {
		return nil, errors.New("length must be at least 1")
	}
	if c.Delay.From < 0 || c.MaxDelay < 0 {
		return nil, errors.New("delay and maxDelay can't be negative")
	}
	if c.MaxDelay == 0 {
		mask.maxDelay = millis(defaultSNIFragmentMaxDelay)
	}
	if c.MaxSplit == 0 {
		mask.maxSplit = defaultSNIFragmentMaxSplit
	}
	if mask.maxSplit < 2 {
		return nil, errors.New("maxSplit must be at least 2")
	}
	return mask, nil
}

func millis(value int32) time.Duration {
	return time.Duration(value) * time.Millisecond
}

type sniFragmentTcpmask struct {
	lengthMin, lengthMax int
	delayMin, delayMax   time.Duration
	maxDelay             time.Duration
	maxSplit             int
}

func (m *sniFragmentTcpmask) WrapConnClient(_ context.Context, conn net.Conn, _ *xnet.Destination, _ *internet.MaskDialer) (net.Conn, error) {
	return &sniFragmentConn{Conn: conn, mask: m, writeDeadline: pipe.MakeDeadline(), closed: make(chan struct{})}, nil
}

// WrapConnServer leaves the connection as it is: only a client sends a ClientHello.
func (m *sniFragmentTcpmask) WrapConnServer(_ context.Context, conn net.Conn) (net.Conn, error) {
	return conn, nil
}

// cuts returns where the pieces of a ClientHello end, the last one at the end of its server name.
func (m *sniFragmentTcpmask) cuts(nameStart, nameEnd int) []int {
	// long enough for maxSplit pieces, one of them for the cut in the name below
	shortest := (nameEnd + m.maxSplit - 2) / (m.maxSplit - 1)
	var cuts []int
	nameIsCut := nameEnd-nameStart < 2
	for at := 0; ; {
		next := at + max(randBetween(m.lengthMin, m.lengthMax), shortest)
		if !nameIsCut && at <= nameStart && next >= nameEnd {
			next = randBetween(nameStart+1, nameEnd-1) // the piece would carry the whole name
		}
		if next >= nameEnd {
			return append(cuts, nameEnd)
		}
		nameIsCut = nameIsCut || next > nameStart
		cuts = append(cuts, next)
		at = next
	}
}

// delays returns count pauses, together no longer than maxDelay.
func (m *sniFragmentTcpmask) delays(count int) []time.Duration {
	delays := make([]time.Duration, count)
	var total time.Duration
	for i := range delays {
		delays[i] = randBetween(m.delayMin, m.delayMax)
		total += delays[i]
	}
	if total > m.maxDelay {
		scale := float64(m.maxDelay) / float64(total)
		for i := range delays {
			delays[i] = time.Duration(float64(delays[i]) * scale)
		}
	}
	return delays
}

func randBetween[T int | time.Duration](from, to T) T {
	return from + T(rand.Int64N(int64(to-from)+1))
}

type sniFragmentConn struct {
	net.Conn
	mask *sniFragmentTcpmask

	writeAccess   sync.Mutex
	started       bool
	writeDeadline pipe.Deadline
	closeOnce     sync.Once
	closed        chan struct{}
}

// RawConn and Splice are Xray's TcpMaskConn: after the ClientHello the mask changes nothing.
func (c *sniFragmentConn) RawConn() net.Conn { return c.Conn }
func (c *sniFragmentConn) Splice() bool      { return true }

func (c *sniFragmentConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return c.Conn.Write(b)
	}
	c.writeAccess.Lock()
	if c.started {
		c.writeAccess.Unlock()
		return c.Conn.Write(b)
	}
	defer c.writeAccess.Unlock()
	c.started = true
	name := tf.IndexTLSServerName(b)
	if name == nil || name.Length == 0 || name.Index+name.Length > len(b) {
		return c.Conn.Write(b)
	}
	ends := c.mask.cuts(name.Index, name.Index+name.Length)
	if ends[len(ends)-1] < len(b) {
		ends = append(ends, len(b))
	}
	delays := c.mask.delays(len(ends) - 1)
	// Each write has its time from the start, so timers that fire late do not add up over many pieces.
	next := time.Now()
	written := 0
	for i, end := range ends {
		if i > 0 {
			next = next.Add(delays[i-1])
			if err := c.waitUntil(next); err != nil {
				return written, err
			}
		}
		n, err := c.Conn.Write(b[written:end])
		written += n
		if err != nil {
			return written, err
		}
	}
	return written, nil
}

// waitUntil ends early when the connection is closed or its write deadline passes.
func (c *sniFragmentConn) waitUntil(at time.Time) error {
	wait := time.Until(at)
	if wait <= 0 {
		return nil // the next write finds a closed connection or a passed deadline itself
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-c.closed:
		return net.ErrClosed
	case <-c.writeDeadline.Wait():
		return os.ErrDeadlineExceeded
	}
}

func (c *sniFragmentConn) SetDeadline(t time.Time) error {
	c.writeDeadline.Set(t)
	return c.Conn.SetDeadline(t)
}

func (c *sniFragmentConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadline.Set(t)
	return c.Conn.SetWriteDeadline(t)
}

func (c *sniFragmentConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// HasSNIFragment tells whether an sni-fragment mask is among the tcp masks of options.
func HasSNIFragment(options *option.FinalMaskOptions) bool {
	if options == nil {
		return false
	}
	for _, mask := range options.TCP {
		if strings.EqualFold(mask.Type, SNIFragmentType) {
			return true
		}
	}
	return false
}
