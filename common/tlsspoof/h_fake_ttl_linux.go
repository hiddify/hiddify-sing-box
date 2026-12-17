package tlsspoof

import (
	"net"
	"syscall"
	"time"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"

	"golang.org/x/sys/unix"
)

// FakeTTLSupported reports whether this platform has fake-ttl (Linux and Android: vmsplice).
const FakeTTLSupported = true

// fakeSentPoll is how often the kernel is asked whether the fake has left the socket.
const fakeSentPoll = 50 * time.Microsecond

// WriteFakeTTL writes b to conn, a TCP connection that has sent nothing yet, as the server must see
// it, while the first min(len(fake), len(b)) bytes leave the socket first as fake, with the given
// TTL (hop limit), and are then retransmitted by the kernel as the real bytes. The rest of b is
// written to conn after them. conn must lead to a *net.TCPConn, and the bytes it writes must reach
// that socket unchanged.
func WriteFakeTTL(conn net.Conn, fake []byte, b []byte, ttl int) (int, error) {
	if len(b) == 0 {
		return conn.Write(b)
	}
	if len(fake) == 0 {
		return 0, E.New("fake-ttl: empty fake")
	}
	if ttl < 1 || ttl > 255 {
		return 0, E.New("fake-ttl: ttl must be from 1 to 255")
	}
	tcpConn, isTCP := common.Cast[*net.TCPConn](conn)
	if !isTCP {
		return 0, E.New("fake-ttl: underlying conn is not *net.TCPConn")
	}
	remote := M.AddrPortFromNet(tcpConn.RemoteAddr())
	if !remote.IsValid() {
		return 0, E.New("fake-ttl: invalid remote address")
	}
	rawConn, err := tcpConn.SyscallConn()
	if err != nil {
		return 0, E.Cause(err, "fake-ttl: syscall conn")
	}
	size := min(len(fake), len(b))
	err = sendFakeTTL(rawConn, fake[:size], b[:size], ttl, remote.Addr().Unmap().Is4())
	if err != nil {
		return 0, err
	}
	if size == len(b) {
		return size, nil
	}
	n, err := conn.Write(b[size:])
	return size + n, err
}

// sendFakeTTL puts fake into the socket's send queue by reference (vmsplice and splice from an
// anonymous page), with the TTL lowered, waits until it has been sent, then writes real (as long as
// fake) over the page and restores the TTL. The kernel keeps the page until the server acknowledges
// those bytes, so every retransmission carries real, with the socket's own TTL.
//
// The page is overwritten and the TTL restored on every path, error or not, in that order: a fake
// that has not left yet then leaves as the real bytes, and never reaches the server.
func sendFakeTTL(rawConn syscall.RawConn, fake []byte, real []byte, ttl int, ipv4 bool) (err error) {
	if len(fake) != len(real) {
		return E.New("fake-ttl: fake and real lengths differ")
	}
	level, option := unix.IPPROTO_IP, unix.IP_TTL
	if !ipv4 {
		level, option = unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
	}
	pageSize := unix.Getpagesize()
	page, err := unix.Mmap(-1, 0, (len(fake)+pageSize-1)/pageSize*pageSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return E.Cause(err, "fake-ttl: mmap")
	}
	// munmap only drops the mapping: the socket keeps its own reference to the page.
	defer unix.Munmap(page)
	copy(page, fake)
	var pipe [2]int
	err = unix.Pipe2(pipe[:], unix.O_CLOEXEC)
	if err != nil {
		return E.Cause(err, "fake-ttl: pipe")
	}
	defer unix.Close(pipe[0])
	defer unix.Close(pipe[1])

	var savedTTL int
	var controlErr error
	err = rawConn.Control(func(fd uintptr) {
		savedTTL, controlErr = unix.GetsockoptInt(int(fd), level, option)
		if controlErr != nil {
			controlErr = E.Cause(controlErr, "fake-ttl: read ttl")
			return
		}
		controlErr = unix.SetsockoptInt(int(fd), level, option, ttl)
		if controlErr != nil {
			controlErr = E.Cause(controlErr, "fake-ttl: set ttl")
		}
	})
	if err == nil {
		err = controlErr
	}
	if err != nil {
		return err
	}
	defer func() {
		copy(page, real)
		var restoreErr error
		controlErr := rawConn.Control(func(fd uintptr) {
			restoreErr = unix.SetsockoptInt(int(fd), level, option, savedTTL)
		})
		if restoreErr == nil {
			restoreErr = controlErr
		}
		if err == nil && restoreErr != nil {
			err = E.Cause(restoreErr, "fake-ttl: restore ttl")
		}
	}()

	iovec := unix.Iovec{Base: &page[0]}
	iovec.SetLen(len(fake))
	n, err := unix.Vmsplice(pipe[1], []unix.Iovec{iovec}, 0)
	if err != nil {
		return E.Cause(err, "fake-ttl: vmsplice")
	}
	if n != len(fake) {
		return E.New("fake-ttl: vmsplice took ", n, " of ", len(fake), " bytes")
	}
	remaining := len(fake)
	var spliceErr error
	err = rawConn.Write(func(fd uintptr) bool {
		for remaining > 0 {
			spliced, err := unix.Splice(pipe[0], nil, int(fd), nil, remaining, unix.SPLICE_F_NONBLOCK)
			if err == unix.EAGAIN {
				return false
			}
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				spliceErr = err
				return true
			}
			remaining -= int(spliced)
		}
		return true
	})
	if err == nil {
		err = spliceErr
	}
	if err != nil {
		return E.Cause(err, "fake-ttl: splice")
	}
	return waitSent(rawConn)
}

// waitSent waits until the socket has sent all it has queued, at most one retransmission timeout:
// by then the kernel resends on its own. A kernel without tcpi_notsent_bytes (before 4.6) reads it
// as 0, so the fake may still be queued when it is overwritten and then never leaves; the
// connection works, without the spoof.
func waitSent(rawConn syscall.RawConn) error {
	var deadline time.Time
	for {
		var info *unix.TCPInfo
		var infoErr error
		err := rawConn.Control(func(fd uintptr) {
			info, infoErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		})
		if err == nil {
			err = infoErr
		}
		if err != nil {
			return E.Cause(err, "fake-ttl: read tcp info")
		}
		if info.Notsent_bytes == 0 {
			return nil
		}
		if deadline.IsZero() {
			deadline = time.Now().Add(time.Duration(info.Rto) * time.Microsecond)
		} else if time.Now().After(deadline) {
			return nil
		}
		time.Sleep(fakeSentPoll)
	}
}
