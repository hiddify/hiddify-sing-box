//go:build windows

// Ported from patterniha/Xray-core's "Decoy222" dialMode
// (https://github.com/patterniha/Xray-core, transport/internet/decoy at abed16e3d026, Mozilla Public
// License 2.0). Changes: only its
// TransmitFile method, no WinDivert; the hop probes go through the caller's dialer, the logs through
// sing-box's logger, no counters.

package decoy222

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/windows"
)

const (
	slotWait       = decoyAckWait + time.Second
	sioTCPInfo     = 0xD8000027
	ipOptions      = 1
	ipUserMTU      = 76
	tcpEstablished = 4
	// IP_USER_MTU takes 576 or more, the headers of an IPv4 packet are 40 of them
	shortestResend = 536
)

var (
	// a client Windows runs two TransmitFile calls at a time, system wide; a third waits
	// in the kernel, where the swap would overtake it
	slots      = make(chan struct{}, 2)
	slotWarned atomic.Int64
	fileSerial atomic.Uint64
	// this Windows did not go back to full packets after a short resend
	keepResend atomic.Bool
)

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
	drop     decoyDrop
	end      int
	before   *tcpInfo
	sid      atomic.Pointer[[]byte]
	reported atomic.Bool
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
	queued, err := decoySend(c.ctx, c.raw, plan.real, plan.decoy, drop, c.ipv6, acked)
	switch {
	case err == nil:
		if first {
			go c.watchDecoy()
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

func (c *decoyConn) reportReached() {
	if !c.reported.CompareAndSwap(false, true) {
		return
	}
	// answered after a retransmit: most likely the resend still carried the decoy
	if info := connInfo(c.raw); info != nil && c.before != nil && info.BytesRetrans > c.before.BytesRetrans {
		logWarning(c.ctx, "Decoy222: the decoy reached ", c.addr, " in a retransmit, the TransmitFile swap may not work here")
	} else {
		logWarning(c.ctx, "Decoy222: the decoy sent with ", c.drop, " reached ", c.addr)
	}
	if c.key != "" {
		ttls.reached(c.key, c.drop)
	}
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
		info := connInfo(c.raw)
		if info == nil {
			return
		}
		if !acked && info.InFlight == 0 && info.BytesOut-before.BytesOut >= uint64(c.end) {
			acked, deadline = true, time.Now().Add(decoyVerdictWait)
			// all acked with no retransmit: the server took the decoy itself
			if info.BytesRetrans == before.BytesRetrans {
				c.reportReached()
			}
		}
		if info.BytesIn > before.BytesIn {
			if c.key != "" {
				ttls.worked(c.key)
			}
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

func takeSlot(ctx context.Context) bool {
	select {
	case slots <- struct{}{}:
		return true
	default:
	}
	if now, last := time.Now().Unix(), slotWarned.Load(); now-last >= 10 && slotWarned.CompareAndSwap(last, now) {
		logWarning(ctx, "Decoy222: Windows sends two TransmitFile decoys at a time, new connections wait")
	}
	select {
	case slots <- struct{}{}:
		return true
	case <-time.After(slotWait):
		return false
	}
}

// decoyFile holds the decoy in a file TransmitFile sends from the file cache: TCP keeps the
// cache pages, so a write to the file changes what a retransmission sends.
type decoyFile struct {
	file    *os.File
	event   windows.Handle
	ov      windows.Overlapped
	started bool
}

// Windows deletes a decoy file when its handle closes, a kill included. Only a power cut
// leaves one, and a file another xray still holds open can't be removed.
var sweepStale = sync.OnceFunc(func() {
	stale, _ := filepath.Glob(filepath.Join(os.TempDir(), "hiddify-decoy-*"))
	for _, path := range stale {
		_ = os.Remove(path)
	}
})

func newDecoyFile(decoy []byte) (*decoyFile, error) {
	sweepStale()
	path := filepath.Join(os.TempDir(), fmt.Sprintf("hiddify-decoy-%d-%d", os.Getpid(), fileSerial.Add(1)))
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	fh, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.CREATE_ALWAYS, windows.FILE_ATTRIBUTE_TEMPORARY|windows.FILE_FLAG_DELETE_ON_CLOSE, 0)
	if err != nil {
		return nil, fmt.Errorf("decoy file: %w", err)
	}
	t := &decoyFile{file: os.NewFile(uintptr(fh), path)}
	if _, err = t.file.WriteAt(decoy, 0); err == nil {
		t.event, err = windows.CreateEvent(nil, 1, 0, nil)
	}
	if err != nil {
		t.file.Close()
		return nil, fmt.Errorf("decoy file: %w", err)
	}
	// the low bit keeps the completion off the Go runtime's completion port
	t.ov.HEvent = t.event | 1
	return t, nil
}

func (t *decoyFile) send(h windows.Handle, real []byte, drop decoyDrop, ipv6 bool) (queued bool, err error) {
	before := handleInfo(h)
	if before == nil {
		return false, fmt.Errorf("needs Windows 10 1703 or later (no SIO_TCP_INFO)")
	}
	undo, err := setDrop(h, drop, ipv6)
	if err != nil {
		return false, fmt.Errorf("failed to set %v: %w", drop, err)
	}
	n := uint32(len(real))
	if err = windows.TransmitFile(h, windows.Handle(t.file.Fd()), n, n, &t.ov, nil, windows.TF_USE_KERNEL_APC|windows.TF_WRITE_BEHIND); err != nil && err != windows.ERROR_IO_PENDING {
		_ = undo()
		return false, fmt.Errorf("TransmitFile failed: %w", err)
	}
	t.started = true
	if !waitOut(h, before, uint64(n)) {
		// still in the kernel, where a swap would send the real bytes with the drop: the
		// caller closes
		_ = windows.CancelIoEx(h, &t.ov)
		_ = undo()
		return true, fmt.Errorf("the decoy was not sent within %v", decoyQueueWait)
	}
	// the decoy may still sit in a queue below TCP (Wi-Fi, a tunnel adapter)
	time.Sleep(min(max(decoySettle, time.Duration(before.RttUs)*time.Microsecond), decoySettleMost))
	_, err = t.file.WriteAt(real, 0)
	// restore at once: the retransmit must carry the swapped-in real bytes without the drop
	if rerr := undo(); err == nil && rerr != nil {
		err = fmt.Errorf("failed to restore the socket after %v: %w", drop, rerr)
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

// finish frees the slot once Windows is done with the file: at the ack of the resent bytes.
func (t *decoyFile) finish(raw syscall.RawConn, acked chan<- struct{}) {
	if t.started {
		if s, _ := windows.WaitForSingleObject(t.event, uint32(decoyAckWait/time.Millisecond)); s != windows.WAIT_OBJECT_0 {
			_ = raw.Control(func(fd uintptr) { _ = windows.CancelIoEx(windows.Handle(fd), &t.ov) })
			_, _ = windows.WaitForSingleObject(t.event, windows.INFINITE)
		}
	}
	close(acked)
	t.file.Close()
	_ = windows.CloseHandle(t.event)
	<-slots
}

// decoySend: queued false means nothing was sent. acked closes when the server has real.
func decoySend(ctx context.Context, raw syscall.RawConn, real, decoy []byte, drop decoyDrop, ipv6 bool, acked chan<- struct{}) (queued bool, err error) {
	if len(real) != len(decoy) || len(real) == 0 {
		return false, fmt.Errorf("internal error, the decoy and the real bytes differ in length")
	}
	if !takeSlot(ctx) {
		return false, fmt.Errorf("no free TransmitFile slot within %v", slotWait)
	}
	t, err := newDecoyFile(decoy)
	if err != nil {
		<-slots
		return false, err
	}
	if cerr := raw.Control(func(fd uintptr) { queued, err = t.send(windows.Handle(fd), real, drop, ipv6) }); cerr != nil {
		err = cerr
	}
	go t.finish(raw, acked)
	return queued, err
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
