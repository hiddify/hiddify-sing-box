//go:build windows

// Ported from patterniha/Xray-core's "Decoy222" dialMode
// (https://github.com/patterniha/Xray-core, transport/internet/decoy at 0ede5d30e090, Mozilla Public
// License 2.0). Changes: only its
// method without administrator rights, no WinDivert; the hop probes go through the caller's dialer, the logs through
// sing-box's logger, no counters.

package decoy222

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/windows"
)

const (
	sioTCPInfo     = 0xD8000027
	ipOptions      = 1
	ipUserMTU      = 76
	tcpEstablished = 4
	// IP_USER_MTU takes 576 or more, the headers of an IPv4 packet are 40 of them
	shortestResend = 536
)

// this Windows did not go back to full packets after a short resend
var keepResend atomic.Bool

// tcpInfo is TCP_INFO_v0 from mstcpip.h, Windows 10 1703 and later.
type tcpInfo struct {
	State, Mss                                              uint32
	ConnMs                                                  uint64
	Timestamps                                              bool
	RttUs, MinRttUs, InFlight, Cwnd, SndWnd, RcvWnd, RcvBuf uint32
	BytesOut, BytesIn                                       uint64
	Reordered, BytesRetrans, FastRetrans, DupAcks, Timeouts uint32
	SynRetrans                                              uint8
}

// acked counts the bytes the server has confirmed.
func (i *tcpInfo) acked() uint64 {
	return i.BytesOut - uint64(i.BytesRetrans) - uint64(i.InFlight)
}

func handleInfo(h windows.Handle) *tcpInfo {
	var version, n uint32
	info := &tcpInfo{}
	if windows.WSAIoctl(h, sioTCPInfo, (*byte)(unsafe.Pointer(&version)), uint32(unsafe.Sizeof(version)), (*byte)(unsafe.Pointer(info)), uint32(unsafe.Sizeof(*info)), &n, nil, 0) != nil {
		return nil
	}
	// 3 s stands for nothing measured, as after a lost SYN: every wait would follow it
	if info.RttUs >= 3000000 {
		info.RttUs = 200000
	}
	return info
}

func connInfo(raw syscall.RawConn) (info *tcpInfo) {
	_ = raw.Control(func(fd uintptr) { info = handleInfo(windows.Handle(fd)) })
	return info
}

func (c *decoyConn) usable(d decoyDrop) bool {
	return d.kind == dropTTL || d.kind == dropOptions && !c.ipv6
}

func setDrop(h windows.Handle, d decoyDrop, ipv6 bool) (undo func() error, err error) {
	if d.kind == dropOptions {
		err = windows.Setsockopt(h, windows.IPPROTO_IP, ipOptions, &ipOptionNops[0], int32(len(ipOptionNops)))
		return func() error { return windows.Setsockopt(h, windows.IPPROTO_IP, ipOptions, &ipOptionNops[0], 0) }, err
	}
	level, opt := ttlSockopt(ipv6)
	old, err := windows.GetsockoptInt(h, level, opt)
	if err == nil {
		err = windows.SetsockoptInt(h, level, opt, d.ttl)
	}
	return func() error { return windows.SetsockoptInt(h, level, opt, old) }, err
}

type decoyConn struct {
	net.Conn
	raw      syscall.RawConn
	addr     *net.TCPAddr
	ipv6     bool
	opt      *decoyOption
	ctx      context.Context
	probe    ProbeFunc
	key      string
	phase    atomic.Int32
	held     []byte
	late     *time.Timer
	drop     decoyDrop
	end      int
	before   *tcpInfo
	resent   atomic.Bool
	sid      atomic.Pointer[[]byte]
	reported atomic.Bool
	closing  atomic.Pointer[tcpInfo]
	sending  sync.Mutex
	buffer   sync.Once
}

func newDecoyConn(ctx context.Context, conn net.Conn, opt *decoyOption, probe ProbeFunc) (net.Conn, error) {
	tcpConn, ok := socketOf(conn)
	if !ok {
		return nil, E.New("Decoy222 needs the TCP connection itself")
	}
	addr, isTCP := tcpConn.RemoteAddr().(*net.TCPAddr)
	if !isTCP {
		return nil, E.New("Decoy222: the connection is closed")
	}
	raw, err := tcpConn.SyscallConn()
	if err != nil {
		return nil, err
	}
	c := &decoyConn{Conn: conn, raw: raw, addr: addr, ipv6: addr.IP.To4() == nil, opt: opt, ctx: ctx, probe: probe}
	if opt.drop.kind == dropAuto {
		c.key = ttlKey(conn.LocalAddr(), addr)
	}
	return c, nil
}

func (c *decoyConn) Close() error {
	// a closed socket tells nothing, and a second Close reads nil: keep what the first read
	if info := connInfo(c.raw); info != nil {
		c.closing.Store(info)
	}
	return c.Conn.Close()
}

func (c *decoyConn) info() (info *tcpInfo, gone bool) {
	if info = connInfo(c.raw); info != nil {
		return info, false
	}
	return c.closing.Load(), true
}

func (c *decoyConn) spoof(p []byte, skip int, first bool) (int, error) {
	if !c.ipv6 {
		c.opt.least = shortestResend
	}
	plan, ok := buildDecoyPlan(p[skip:], c.opt)
	if !ok {
		return c.unchanged(p, plan.why)
	}
	if plan.why != "" && c.opt.strict {
		return c.unchanged(p, "the decoy would fall back to "+plan.how+": "+plan.why)
	}
	drop, ok := c.pickDrop()
	if !ok {
		why := "no way to drop the decoy is known"
		if drop.kind == dropMD5 {
			why = drop.String() + " does not work on Windows"
		}
		return c.unchanged(p, why)
	}
	pre := p[:skip]
	before := connInfo(c.raw)
	sent := 0
	if len(pre) > 0 {
		n, err := c.Conn.Write(pre)
		sent += n
		if err != nil {
			return sent, err
		}
		// the prefix must leave before the drop is set
		left := false
		_ = c.raw.Control(func(fd uintptr) { left = waitOut(windows.Handle(fd), before, uint64(n)) })
		if !left {
			n, err := c.unchanged(p[sent:], "the bytes before the ClientHello did not leave")
			return sent + n, err
		}
	}
	if first {
		// set before the send: the answer can arrive before it returns
		c.drop, c.end, c.before = drop, len(pre)+len(plan.real), before
		if sid := helloSessionID(plan.decoy); sid != nil && !bytes.Equal(sid, helloSessionID(p)) {
			c.sid.Store(&sid)
		}
	}
	acked := make(chan struct{})
	c.sending.Lock()
	queued, err := decoySend(c.raw, plan.real, plan.decoy, drop, c.ipv6, acked)
	c.sending.Unlock()
	c.buffer.Do(c.keepSendBuffer)
	switch {
	case err == nil:
		if first {
			go func() {
				c.watchDecoy()
				c.watchLimit("Decoy222")
			}()
		}
		if plan.why != "" {
			logWarning(c.ctx, "Decoy222: ", plan.how, " decoy sent to ", c.addr, " with ", drop, ", ", plan.why)
		} else {
			logInfo(c.ctx, "Decoy222: ", plan.how, " decoy sent to ", c.addr, " with ", drop)
		}
	case !queued:
		n, err := c.unchanged(p[sent:], "the decoy could not be sent: "+err.Error())
		return sent + n, err
	default:
		logWarning(c.ctx, "Decoy222: closed the connection to ", c.addr, ": ", err)
		c.Conn.Close()
		return sent, err
	}
	sent += len(plan.real)
	if len(plan.tail) > 0 {
		n, err := c.Conn.Write(plan.tail)
		if err != nil {
			return min(sent+n, len(p)), err
		}
		if !c.ipv6 {
			c.shortResend(len(plan.real), acked)
		}
	}
	return len(p), nil
}

// shortResend makes Windows' resend of the first part as long as that part, n bytes: Windows
// fills it up to a full packet with bytes that follow, which the server has. Packets stay that
// short until the server has the first part. It needs Windows 10 2004 or later.
func (c *decoyConn) shortResend(n int, acked <-chan struct{}) {
	before := connInfo(c.raw)
	if before == nil || n >= int(before.Mss) || keepResend.Load() {
		return
	}
	mtu := max(n, shortestResend) + 40
	if before.Timestamps {
		mtu += 12
	}
	limited := false
	_ = c.raw.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		// a limit the user set stays, -1 is none
		if old, err := windows.GetsockoptInt(h, windows.IPPROTO_IP, ipUserMTU); err == nil && old == -1 {
			limited = windows.SetsockoptInt(h, windows.IPPROTO_IP, ipUserMTU, mtu) == nil
		}
	})
	if !limited {
		return
	}
	go func() {
		<-acked
		var after *tcpInfo
		_ = c.raw.Control(func(fd uintptr) {
			h := windows.Handle(fd)
			_ = windows.SetsockoptInt(h, windows.IPPROTO_IP, ipUserMTU, -1)
			// Windows works out the packet size again when the IP options are set, here to none
			_ = windows.Setsockopt(h, windows.IPPROTO_IP, ipOptions, &ipOptionNops[0], 0)
			after = handleInfo(h)
		})
		if after != nil && after.Mss < before.Mss {
			keepResend.Store(true)
			logWarning(c.ctx, "Decoy222: packets to ", c.addr, " stay at ", after.Mss, " bytes, later connections keep Windows' long resend")
		}
	}()
}

// sentAgain: the first part went out a second time.
func (c *decoyConn) sentAgain() bool {
	info, _ := c.info()
	return c.resent.Load() || info != nil && c.before != nil && info.BytesRetrans > c.before.BytesRetrans
}

// silent: nothing came back since the decoy, not even a SACK.
func (c *decoyConn) silent(info *tcpInfo) bool {
	return c.before != nil && info.silent(c.before)
}

func (i *tcpInfo) silent(before *tcpInfo) bool {
	return i.DupAcks == before.DupAcks && i.BytesIn == before.BytesIn && i.acked() == before.acked()
}

func (i *tcpInfo) silentWait() time.Duration {
	if i.SynRetrans > 0 {
		// the RTT is a guess, or what Windows remembers of the address
		return silentWait(0)
	}
	return silentWait(i.RttUs)
}

func watchSilent(raw syscall.RawConn) (wait time.Duration, silent func() bool) {
	before := connInfo(raw)
	if before == nil {
		return 0, nil
	}
	return before.silentWait(), func() bool {
		info := connInfo(raw)
		return info != nil && info.silent(before)
	}
}

// watchDecoy judges the decoy by SIO_TCP_INFO: no data back means the drop broke the
// connection.
func (c *decoyConn) watchDecoy() {
	before := c.before
	if before == nil {
		return
	}
	acked := false
	deadline := time.Now().Add(decoyAckWait)
	lost := time.Now().Add(before.silentWait())
	for wait := 5 * time.Millisecond; ; wait = min(2*wait, 100*time.Millisecond) {
		info, gone := c.info()
		if info == nil {
			return
		}
		// only up to c.end: a server that answers the decoy with an alert never acks the rest
		if !acked && int64(info.acked()-before.acked()) >= int64(c.end) {
			acked, deadline = true, time.Now().Add(decoyVerdictWait)
			// acked with no retransmit: the server took the decoy itself
			if info.BytesRetrans == before.BytesRetrans && !c.resent.Load() {
				c.reportReached()
			}
		}
		if info.BytesIn > before.BytesIn {
			if c.key != "" {
				ttls.worked(c.key)
			}
			return
		}
		if gone {
			return
		}
		if info.State != tcpEstablished || !time.Now().Before(deadline) {
			if c.key != "" && !c.reported.Load() {
				logWarning(c.ctx, "Decoy222: no answer from ", c.addr, " after the decoy sent with ", c.drop)
				c.failed()
			}
			return
		}
		if time.Now().After(lost) && c.silent(info) {
			c.giveUp()
			return
		}
		time.Sleep(wait)
	}
}

const (
	keepIdle, keepInterval, keepCount, userTimeout = windows.TCP_KEEPIDLE, windows.TCP_KEEPINTVL, windows.TCP_KEEPCNT, windows.TCP_MAXRTMS
	// Windows counts what a server sends again like new data: two packets in a second may be that
	newData = 3000
	// so it asks healthy servers too, and some lines lose many packets
	keepLost = 5
)

type socket = syscall.Handle

func (c *decoyConn) traffic() traffic {
	info, gone := c.info()
	if info == nil {
		return traffic{}
	}
	return traffic{
		confirmed: info.acked(),
		received:  info.BytesIn,
		arrived:   info.BytesIn,
		answers:   uint64(info.DupAcks),
		resent:    uint64(info.BytesRetrans),
		waiting:   info.InFlight > 0 && info.SndWnd >= info.InFlight,
		open:      !gone && info.State == tcpEstablished,
		ended:     info.State == 0,
	}
}

// decoyBuffer is the memory the decoy is sent from. While the send buffer is 0 Windows does not
// copy it: TCP keeps it until the ack, so what is written there changes what a retransmission sends.
type decoyBuffer struct {
	data    []byte
	event   windows.Handle
	ov      windows.Overlapped
	pending bool
}

func (b *decoyBuffer) send(h windows.Handle, real []byte, drop decoyDrop, ipv6 bool) (queued bool, err error) {
	before := handleInfo(h)
	if before == nil {
		return false, fmt.Errorf("needs Windows 10 1703 or later (no SIO_TCP_INFO)")
	}
	size, err := windows.GetsockoptInt(h, windows.SOL_SOCKET, windows.SO_SNDBUF)
	if err != nil {
		return false, err
	}
	undo, err := setDrop(h, drop, ipv6)
	if err != nil {
		return false, fmt.Errorf("failed to set %v: %w", drop, err)
	}
	if err = windows.SetsockoptInt(h, windows.SOL_SOCKET, windows.SO_SNDBUF, 0); err == nil {
		err = windows.WSASend(h, &windows.WSABuf{Len: uint32(len(b.data)), Buf: &b.data[0]}, 1, nil, 0, &b.ov, nil)
	}
	_ = windows.SetsockoptInt(h, windows.SOL_SOCKET, windows.SO_SNDBUF, size)
	if b.pending = err == windows.ERROR_IO_PENDING; !b.pending {
		_ = undo()
		if err == nil {
			return true, fmt.Errorf("Windows copied the decoy, a retransmission would carry it too")
		}
		return false, fmt.Errorf("sending it from memory failed: %w", err)
	}
	if !waitOut(h, before, uint64(len(b.data))) {
		// still in the kernel, where a swap would send the real bytes with the drop: the
		// caller closes
		_ = windows.CancelIoEx(h, &b.ov)
		_ = undo()
		return true, fmt.Errorf("the decoy was not sent within %v", decoyQueueWait)
	}
	// the decoy may still sit in a queue below TCP (Wi-Fi, a tunnel adapter)
	time.Sleep(min(max(decoySettle, time.Duration(before.RttUs)*time.Microsecond), decoySettleMost))
	copy(b.data, real)
	// restore at once: the retransmit must carry the swapped-in real bytes without the drop
	if err = undo(); err != nil {
		err = fmt.Errorf("failed to restore the socket after %v: %w", drop, err)
	}
	return true, err
}

func waitOut(h windows.Handle, before *tcpInfo, n uint64) bool {
	if before == nil {
		return true
	}
	for deadline := time.Now().Add(decoyQueueWait); time.Now().Before(deadline); time.Sleep(decoyPoll) {
		if info := handleInfo(h); info == nil || info.BytesOut-before.BytesOut >= n {
			return info != nil
		}
	}
	return false
}

// finish keeps the memory until Windows is done with it: at the ack of the resent bytes, or when
// the connection ends.
func (b *decoyBuffer) finish(acked chan<- struct{}) {
	for b.pending {
		if s, _ := windows.WaitForSingleObject(b.event, 0); s == windows.WAIT_OBJECT_0 {
			break
		}
		time.Sleep(5 * decoyPoll)
	}
	close(acked)
	_ = windows.CloseHandle(b.event)
}

// decoySend: queued false means nothing was sent. acked closes when the server has real.
func decoySend(raw syscall.RawConn, real, decoy []byte, drop decoyDrop, ipv6 bool, acked chan<- struct{}) (queued bool, err error) {
	if len(real) != len(decoy) || len(real) == 0 {
		return false, fmt.Errorf("internal error, the decoy and the real bytes differ in length")
	}
	b := &decoyBuffer{data: bytes.Clone(decoy)}
	if b.event, err = windows.CreateEvent(nil, 1, 0, nil); err != nil {
		return false, err
	}
	// the low bit keeps the completion off the Go runtime's completion port
	b.ov.HEvent = b.event | 1
	if cerr := raw.Control(func(fd uintptr) { queued, err = b.send(windows.Handle(fd), real, drop, ipv6) }); cerr != nil {
		err = cerr
	}
	go b.finish(acked)
	return queued, err
}

// keepSendBuffer keeps the send buffer at twice what TCP may have under way, as Linux does, until
// the connection ends. Windows has its own way for that, but not once a program has set the buffer:
// an upload would get 64 KB per round trip. It looks ten times a second while that changes, else once.
func (c *decoyConn) keepSendBuffer() {
	least := 0
	_ = c.raw.Control(func(fd uintptr) {
		least, _ = windows.GetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_SNDBUF)
	})
	go func() {
		size, open := least, true
		for quick := 10; open; quick-- {
			tick := time.Second
			if quick > 0 {
				tick /= 10
			}
			// all connections at the same time: the computer wakes up only once
			time.Sleep(tick - time.Duration(time.Now().Nanosecond())%tick)
			open = false
			// the second decoy after a HelloRetryRequest needs the buffer at 0 for a moment
			c.sending.Lock()
			_ = c.raw.Control(func(fd uintptr) {
				h := windows.Handle(fd)
				info := handleInfo(h)
				if info == nil || info.State < tcpEstablished {
					return
				}
				open = true
				if want := max(least, 2*int(min(info.Cwnd, info.SndWnd))); want != size {
					size, quick = want, 10
					open = windows.SetsockoptInt(h, windows.SOL_SOCKET, windows.SO_SNDBUF, size) == nil
				}
			})
			c.sending.Unlock()
		}
	}()
}

// socketRTT returns the round trip time of the socket in microseconds, 0 when it was not measured.
func socketRTT(raw syscall.RawConn) (rttUs uint32, err error) {
	err = raw.Control(func(fd uintptr) {
		// after a second SYN it is a guess, or what Windows remembers of the address
		if info := handleInfo(windows.Handle(fd)); info != nil && info.SynRetrans == 0 {
			rttUs = info.RttUs
		}
	})
	return
}

// probeState reads the state of a probe, ok is false once it is closed.
func probeState(raw syscall.RawConn, _ int) (s sentState, ok bool) {
	info := connInfo(raw)
	if info == nil || info.State != tcpEstablished {
		return s, false
	}
	return sentState{int(info.BytesOut - uint64(info.BytesRetrans)), int(info.acked()), int(info.DupAcks), int(info.BytesRetrans)}, true
}
