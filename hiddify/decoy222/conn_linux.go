//go:build linux

// Ported from patterniha/Xray-core's "Decoy222" dialMode
// (https://github.com/patterniha/Xray-core, transport/internet/decoy at 0ede5d30e090, Mozilla Public
// License 2.0). Changes: the hop
// probes go through the caller's dialer, the logs through sing-box's logger, no counters,
// no memfd_create on Android.

package decoy222

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

var md5Key = []byte("decoy")

var drops = [dropKinds]struct {
	usable func(ipv6 bool) bool
	set    func(fd int, d decoyDrop, ip net.IP, ipv6 bool) (undo func(fd int) error, err error)
}{
	dropTTL: {
		usable: func(bool) bool { return true },
		set: func(fd int, d decoyDrop, _ net.IP, ipv6 bool) (func(int) error, error) {
			level, opt := ttlSockopt(ipv6)
			old, err := unix.GetsockoptInt(fd, level, opt)
			if err == nil {
				err = unix.SetsockoptInt(fd, level, opt, d.ttl)
			}
			return func(fd int) error { return unix.SetsockoptInt(fd, level, opt, old) }, err
		},
	},
	dropOptions: {
		usable: func(ipv6 bool) bool { return !ipv6 },
		set: func(fd int, _ decoyDrop, _ net.IP, _ bool) (func(int) error, error) {
			err := unix.SetsockoptString(fd, unix.IPPROTO_IP, unix.IP_OPTIONS, string(ipOptionNops))
			return func(fd int) error { return unix.SetsockoptString(fd, unix.IPPROTO_IP, unix.IP_OPTIONS, "") }, err
		},
	},
	dropMD5: {
		usable: func(bool) bool { return md5Supported() },
		set: func(fd int, _ decoyDrop, ip net.IP, _ bool) (func(int) error, error) {
			err := setMD5(fd, ip, md5Key)
			return func(fd int) error { return setMD5(fd, ip, nil) }, err
		},
	},
}

func (c *decoyConn) usable(d decoyDrop) bool { return drops[d.kind].usable(c.ipv6) }

type decoyConn struct {
	net.Conn
	raw    syscall.RawConn
	addr   *net.TCPAddr
	ipv6   bool
	opt    *decoyOption
	ctx    context.Context
	probe  ProbeFunc
	key    string
	phase  atomic.Int32
	held   []byte
	late   *time.Timer
	drop   decoyDrop
	end    int
	sent   time.Time
	before *unix.TCPInfo
	// atomic: a proxy may Read on another goroutine than it Writes
	sid      atomic.Pointer[[]byte]
	reported atomic.Bool
	closing  atomic.Pointer[unix.TCPInfo]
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
	fastOpen, protocol := 0, 0
	_ = raw.Control(func(fd uintptr) {
		fastOpen, _ = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_FASTOPEN_CONNECT)
		protocol, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PROTOCOL)
	})
	if fastOpen != 0 {
		return nil, E.New("Decoy222 can't be combined with tcpFastOpen")
	}
	// an MPTCP socket takes no IP_TTL, IP_OPTIONS or TCP_MD5SIG
	if protocol == unix.IPPROTO_MPTCP {
		return nil, E.New("Decoy222 can't be combined with tcpMptcp")
	}
	c := &decoyConn{Conn: conn, raw: raw, addr: addr, ipv6: addr.IP.To4() == nil, opt: opt, ctx: ctx, probe: probe}
	if opt.drop.kind == dropAuto {
		c.key = ttlKey(conn.LocalAddr(), addr)
	}
	return c, nil
}

func (c *decoyConn) Splice() bool { return true }

func (c *decoyConn) Close() error {
	// a closed fd tells nothing, and a second Close reads nil: keep what the first read
	if info := tcpInfo(c.raw); info != nil {
		c.closing.Store(info)
	}
	return c.Conn.Close()
}

func (c *decoyConn) info() (info *unix.TCPInfo, gone bool) {
	if info = tcpInfo(c.raw); info != nil {
		return info, false
	}
	return c.closing.Load(), true
}

func (c *decoyConn) spoof(p []byte, skip int, first bool) (int, error) {
	plan, ok := buildDecoyPlan(p[skip:], c.opt)
	if !ok {
		return c.unchanged(p, plan.why)
	}
	if plan.why != "" && c.opt.strict {
		return c.unchanged(p, "the decoy would fall back to "+plan.how+": "+plan.why)
	}
	drop, ok := c.pickDrop()
	if !ok {
		return c.unchanged(p, "no way to drop the decoy is known")
	}
	pre := p[:skip]
	before := tcpInfo(c.raw)
	sent := 0
	if len(pre) > 0 {
		n, err := c.Conn.Write(pre)
		sent += n
		if err != nil {
			return sent, err
		}
	}
	if first {
		// set before the send: the answer can arrive before decoySend returns
		c.drop, c.end, c.sent, c.before = drop, len(pre)+len(plan.real), time.Now(), before
		if drop.kind == dropTTL {
			if sid := helloSessionID(plan.decoy); sid != nil && !bytes.Equal(sid, helloSessionID(p)) {
				c.sid.Store(&sid)
			}
		}
	}
	if queued, err := decoySend(c.raw, c.addr.IP, plan.real, plan.decoy, drop, c.ipv6); err != nil {
		if !queued {
			n, err := c.unchanged(p[sent:], "the decoy could not be sent: "+err.Error())
			return sent + n, err
		}
		logWarning(c.ctx, "Decoy222: closed the connection to ", c.addr, ": ", err)
		c.Conn.Close()
		return sent, err
	}
	sent += len(plan.real)
	if first {
		go func() {
			c.watchDecoy(before)
			c.watchLimit("Decoy222")
		}()
	}
	if plan.why != "" {
		logWarning(c.ctx, "Decoy222: ", plan.how, " decoy sent to ", c.addr, " with ", drop, ", ", plan.why)
	} else {
		logInfo(c.ctx, "Decoy222: ", plan.how, " decoy sent to ", c.addr, " with ", drop)
	}
	if len(plan.tail) > 0 {
		n, err := c.Conn.Write(plan.tail)
		if err != nil {
			return min(sent+n, len(p)), err
		}
	}
	return len(p), nil
}

// sentAgain: the first part went out a second time.
func (c *decoyConn) sentAgain() bool {
	info, _ := c.info()
	return info != nil && c.before != nil && info.Total_retrans > c.before.Total_retrans
}

var md5Supported = sync.OnceValue(func() bool {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	return setMD5(fd, net.IP{127, 0, 0, 1}, md5Key) == nil
})

// countsBytes: kernels before 4.1 do not, every connection would look silent.
func countsBytes(info *unix.TCPInfo) bool { return info != nil && info.Bytes_acked != 0 }

// silentSince: nothing came back since before, not even a SACK. Kernels before 4.18 have no
// Delivered.
func silentSince(before, info *unix.TCPInfo) bool {
	return info.Bytes_acked == before.Bytes_acked && info.Bytes_received == before.Bytes_received &&
		info.Delivered == before.Delivered && info.Sacked == 0
}

func watchSilent(raw syscall.RawConn) (wait time.Duration, silent func() bool) {
	before := tcpInfo(raw)
	if !countsBytes(before) {
		return 0, nil
	}
	return silentWait(before.Rtt), func() bool {
		info := tcpInfo(raw)
		return info != nil && silentSince(before, info)
	}
}

// No retransmit by the time the stream is acked up to c.end means the server acked the
// decoy itself.
func (c *decoyConn) watchDecoy(before *unix.TCPInfo) {
	if !countsBytes(before) {
		return
	}
	last := before
	if c.key != "" {
		defer func() { c.verdict(before, last) }()
	}
	lost := time.Now().Add(silentWait(before.Rtt))
	wait := 5 * time.Millisecond
	for deadline := time.Now().Add(decoyAckWait); time.Now().Before(deadline); {
		info, gone := c.info()
		if info == nil {
			return
		}
		last = info
		if info.Bytes_acked-before.Bytes_acked >= uint64(c.end) {
			if info.Bytes_retrans == before.Bytes_retrans && info.Total_retrans == before.Total_retrans {
				c.reportReached()
			} else {
				logDebug(c.ctx, "Decoy222: the decoy sent with ", c.drop, " to ", c.addr, " was dropped before the server")
			}
			return
		}
		if gone || info.State == unix.BPF_TCP_CLOSE {
			return
		}
		if time.Now().After(lost) && silentSince(before, info) {
			c.giveUp()
			return
		}
		time.Sleep(wait)
		wait = min(2*wait, 100*time.Millisecond)
	}
}

// verdict judges the drop by TCP_INFO, not by Read: Freedom splices the raw fd past it. No
// data within decoyVerdictWait is a failure too, a middlebox may drop and not reset.
func (c *decoyConn) verdict(before, info *unix.TCPInfo) {
	wait := decoyPoll
	deadline := time.Now().Add(decoyVerdictWait)
	gone := false
	for {
		closed := gone || info == nil || info.State == unix.BPF_TCP_CLOSE || info.State == unix.BPF_TCP_CLOSE_WAIT
		var got uint64
		if info != nil {
			got = info.Bytes_received - before.Bytes_received
		}
		switch {
		// a FIN counts as one byte received, unless we closed first
		case got > 1 || got == 1 && (!closed || gone && info.State == unix.BPF_TCP_ESTABLISHED):
			ttls.worked(c.key)
			return
		case closed, !time.Now().Before(deadline):
			if c.reported.Load() {
				return
			}
			// our own close says nothing, unless the ClientHello stayed unacked for a second
			if gone && got == 0 && info != nil && info.State == unix.BPF_TCP_ESTABLISHED &&
				(info.Bytes_acked-before.Bytes_acked >= uint64(c.end) || time.Since(c.sent) < time.Second) {
				return
			}
			logWarning(c.ctx, "Decoy222: no answer from ", c.addr, " after the decoy sent with ", c.drop)
			c.failed()
			return
		}
		// short steps: an fd closed right after the server data reads as a failure
		time.Sleep(wait)
		wait = min(2*wait, 5*time.Millisecond)
		info, gone = c.info()
	}
}

const (
	keepIdle, keepInterval, keepCount, userTimeout = unix.TCP_KEEPIDLE, unix.TCP_KEEPINTVL, unix.TCP_KEEPCNT, unix.TCP_USER_TIMEOUT
	// what a server sends again counts only as packets
	newData = 1
	// each time it does so Linux begins to count again, and it does after 1.2, 2.4 and 4.8 s
	keepLost = 3
)

type socket = int

func (c *decoyConn) traffic() traffic {
	info, gone := c.info()
	if !countsBytes(info) {
		return traffic{}
	}
	return traffic{
		confirmed: info.Bytes_acked,
		received:  info.Bytes_received,
		arrived:   uint64(info.Data_segs_in),
		answers:   uint64(info.Segs_in - info.Data_segs_in),
		resent:    uint64(info.Total_retrans) * uint64(info.Snd_mss),
		waiting:   info.Retransmits > 0, // not while the server has no room
		open:      !gone && info.State == unix.BPF_TCP_ESTABLISHED,
		ended:     info.State == unix.BPF_TCP_CLOSE,
	}
}

// socketRTT returns the round trip time of the socket in microseconds, 0 when it was not measured.
func socketRTT(raw syscall.RawConn) (rttUs uint32, err error) {
	err = raw.Control(func(fd uintptr) {
		if info, _ := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); info != nil {
			rttUs = info.Rtt
		}
	})
	return
}

// probeState reads the state of a probe that wrote n bytes, ok is false once it is closed. It
// uses only TCP_INFO, Android refuses the SIOCOUTQNSD ioctl to apps.
func probeState(raw syscall.RawConn, n int) (s sentState, ok bool) {
	info := tcpInfo(raw)
	if info == nil || info.State != unix.BPF_TCP_ESTABLISHED {
		return s, false
	}
	// the SYN counts as one byte acked
	return sentState{n - int(info.Notsent_bytes), int(info.Bytes_acked) - 1, int(info.Sacked), int(info.Total_retrans)}, true
}

func setMD5(fd int, ip net.IP, key []byte) error {
	s := &unix.TCPMD5Sig{Keylen: uint16(len(key))}
	copy(s.Key[:], key)
	a := (*[128]byte)(unsafe.Pointer(&s.Addr))
	if v4 := ip.To4(); v4 != nil {
		*(*uint16)(unsafe.Pointer(&a[0])) = unix.AF_INET
		copy(a[4:8], v4)
	} else {
		*(*uint16)(unsafe.Pointer(&a[0])) = unix.AF_INET6
		copy(a[8:24], ip.To16())
	}
	return unix.SetsockoptTCPMD5Sig(fd, unix.IPPROTO_TCP, unix.TCP_MD5SIG, s)
}

// decoySend sends decoy with drop applied, then overwrites the queued pages with real: the
// kernel's retransmission carries the real bytes. queued false means nothing was sent.
func decoySend(raw syscall.RawConn, ip net.IP, real, decoy []byte, drop decoyDrop, ipv6 bool) (queued bool, err error) {
	if len(real) != len(decoy) || len(real) == 0 {
		return false, fmt.Errorf("internal error, the decoy and the real bytes differ in length")
	}
	buf, err := newDecoyBuffer(decoy)
	if err != nil {
		return false, err
	}
	defer buf.close()
	// the decoy may still sit in a queue (a shaper) after the socket memory is freed
	settle := decoySettle
	if info := tcpInfo(raw); info != nil {
		settle = min(max(settle, time.Duration(info.Rtt+info.Rttvar)*time.Microsecond), decoySettleMost)
	}
	waitUnsent(raw)
	var undo func(int) error
	if cerr := raw.Control(func(fd uintptr) { undo, err = drops[drop.kind].set(int(fd), drop, ip, ipv6) }); cerr != nil {
		return false, cerr
	}
	if err != nil {
		return false, fmt.Errorf("failed to set %v: %w", drop, err)
	}
	err = buf.send(raw)
	if err == nil && !waitSent(raw, settle) {
		// still queued: overwriting now would send the real bytes with the decoy's drop
		err = fmt.Errorf("the decoy was not sent within %v", decoyQueueWait)
	}
	if err == nil {
		copy(buf.mem, real)
	}
	// restore at once: a retransmit must carry the swapped-in real bytes without the drop
	var rerr error
	if cerr := raw.Control(func(fd uintptr) { rerr = undo(int(fd)) }); cerr != nil {
		rerr = cerr
	}
	if err == nil && rerr != nil {
		err = fmt.Errorf("failed to restore the socket after %v: %w", drop, rerr)
	}
	return true, err
}

// decoyBuffer holds the decoy in pages the queued skb keeps referencing, so a write to
// them changes what a retransmission sends.
type decoyBuffer struct {
	mem   []byte
	memfd int
	pipe  [2]int
}

var (
	decoyNoMemfd     atomic.Bool
	decoyMemfdCreate = unix.MemfdCreate
)

// The seccomp filter of Android ends the whole app at a system call it does not allow, instead of
// failing the call, and not every version allows memfd_create. vmsplice is in all of them.
func init() { decoyNoMemfd.Store(runtime.GOOS == "android") }

func newDecoyBuffer(decoy []byte) (*decoyBuffer, error) {
	b := &decoyBuffer{memfd: -1, pipe: [2]int{-1, -1}}
	if !decoyNoMemfd.Load() {
		fd, err := decoyMemfdCreate("decoy", unix.MFD_CLOEXEC)
		if err == nil {
			b.memfd = fd
		} else {
			decoyNoMemfd.Store(true)
		}
	}
	var err error
	const rw = unix.PROT_READ | unix.PROT_WRITE
	if b.memfd >= 0 {
		if err = unix.Ftruncate(b.memfd, int64(len(decoy))); err == nil {
			b.mem, err = unix.Mmap(b.memfd, 0, len(decoy), rw, unix.MAP_SHARED)
		}
	} else if b.mem, err = unix.Mmap(-1, 0, len(decoy), rw, unix.MAP_SHARED|unix.MAP_ANONYMOUS); err == nil {
		err = unix.Pipe2(b.pipe[:], unix.O_CLOEXEC)
	}
	if err != nil {
		b.close()
		return nil, fmt.Errorf("decoy buffer: %w", err)
	}
	copy(b.mem, decoy)
	return b, nil
}

func (b *decoyBuffer) send(raw syscall.RawConn) error {
	if b.memfd >= 0 {
		return sendFile(raw, b.memfd, len(b.mem))
	}
	return spliceDecoy(raw, b.pipe, b.mem)
}

func (b *decoyBuffer) close() {
	if b.mem != nil {
		_ = unix.Munmap(b.mem)
	}
	for _, fd := range []int{b.memfd, b.pipe[0], b.pipe[1]} {
		if fd >= 0 {
			unix.Close(fd)
		}
	}
}

func writeAll(raw syscall.RawConn, what string, step func(fd int) (done bool, err error)) error {
	var serr error
	err := raw.Write(func(fd uintptr) bool {
		for {
			done, e := step(int(fd))
			if e == unix.EAGAIN {
				return false
			}
			if e != nil || done {
				serr = e
				return true
			}
		}
	})
	if err != nil {
		return err
	}
	if serr != nil {
		return fmt.Errorf("%s failed: %w", what, serr)
	}
	return nil
}

func sendFile(raw syscall.RawConn, in, n int) error {
	var off int64
	return writeAll(raw, "sendfile", func(fd int) (bool, error) {
		if off >= int64(n) {
			return true, nil
		}
		_, err := unix.Sendfile(fd, in, &off, n-int(off))
		return false, err
	})
}

func spliceDecoy(raw syscall.RawConn, pipe [2]int, mem []byte) error {
	iov := []unix.Iovec{{Base: unsafe.SliceData(mem)}}
	iov[0].SetLen(len(mem))
	queued, err := unix.Vmsplice(pipe[1], iov, 0)
	if err != nil {
		return fmt.Errorf("vmsplice failed: %w", err)
	}
	if queued != len(mem) {
		return fmt.Errorf("vmsplice queued %d of %d bytes", queued, len(mem))
	}
	left := len(mem)
	return writeAll(raw, "splice", func(fd int) (bool, error) {
		if left <= 0 {
			return true, nil
		}
		n, err := unix.Splice(pipe[0], nil, fd, nil, left, unix.SPLICE_F_NONBLOCK)
		if err == nil {
			left -= int(n)
		}
		return false, err
	})
}

// veth frees the socket memory before the peer reads the pages, so settle follows.
func waitSent(raw syscall.RawConn, settle time.Duration) bool {
	sent := waitUnsent(raw)
	deadline := time.Now().Add(decoyQueueWait)
	for wmemAlloc(raw) > 0 {
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(decoyPoll)
	}
	time.Sleep(settle)
	return sent
}

func wmemAlloc(raw syscall.RawConn) int {
	var m [unix.SK_MEMINFO_VARS]uint32
	size := uint32(unsafe.Sizeof(m))
	v := -1
	_ = raw.Control(func(fd uintptr) {
		_, _, e := unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_SOCKET, unix.SO_MEMINFO, uintptr(unsafe.Pointer(&m[0])), uintptr(unsafe.Pointer(&size)), 0)
		if e == 0 {
			v = int(m[unix.SK_MEMINFO_WMEM_ALLOC])
		}
	})
	return v
}

func waitUnsent(raw syscall.RawConn) bool {
	deadline := time.Now().Add(decoyQueueWait)
	for time.Now().Before(deadline) {
		unsent := 0
		var err error
		if cerr := raw.Control(func(fd uintptr) { unsent, err = unix.IoctlGetInt(int(fd), unix.SIOCOUTQNSD) }); cerr != nil || err != nil || unsent == 0 {
			return true
		}
		time.Sleep(decoyPoll)
	}
	return false
}

func tcpInfo(raw syscall.RawConn) *unix.TCPInfo {
	var info *unix.TCPInfo
	_ = raw.Control(func(fd uintptr) { info, _ = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO) })
	return info
}
