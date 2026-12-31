//go:build linux

package decoy222

import (
	"context"
	"io"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func loopbackConn(t *testing.T, d *net.Dialer) (net.Listener, net.Conn, syscall.RawConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	conn, err := d.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	raw, _ := conn.(*net.TCPConn).SyscallConn()
	return ln, conn, raw
}

func accept(t *testing.T, ln net.Listener) net.Conn {
	t.Helper()
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// testConn wraps conn for opt; an auto drop uses the TTL cache entry "k", hop 19, TTL 17.
func testConn(t *testing.T, conn net.Conn, opt *decoyOption) *decoyConn {
	t.Helper()
	wrapped, err := newDecoyConn(context.Background(), conn, opt, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := wrapped.(*decoyConn)
	if c.key != "" {
		old := ttls
		t.Cleanup(func() { ttls = old })
		ttls = newTTLCache()
		ttls.m["k"] = &ttlEntry{hop: 19, margin: ttlMargin, at: time.Now(), until: time.Now().Add(ttlLifetime)}
		c.key, c.drop = "k", ttlDrop(17)
	}
	return c
}

func openFDs(t *testing.T) int {
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(fds)
}

var probeOption = &decoyOption{decoy: "example.com"}

func probeOf(remote net.Addr, probes *atomic.Int32) ProbeFunc {
	return func(ctx context.Context, ttl int) (net.Conn, error) {
		if probes != nil {
			probes.Add(1)
		}
		dialer := ProbeDialer(ContextWithProbeTTL(ctx, ttl), net.Dialer{KeepAlive: -1})
		return dialer.DialContext(ctx, "tcp", remote.String())
	}
}

func TestH_MeasureHopClosesEverySocket(t *testing.T) {
	ln, _, raw := loopbackConn(t, &net.Dialer{})
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := closed.Addr().(*net.TCPAddr)
	closed.Close()
	before := openFDs(t)
	var probes atomic.Int32
	if hop := measureHop(context.Background(), raw, probeOf(refused, nil), false, probeOption); hop != 0 {
		t.Fatalf("a closed port: got hop %d, want 0", hop)
	}
	if hop := measureHop(context.Background(), raw, probeOf(ln.Addr(), &probes), false, probeOption); hop != ttlNearest-1 {
		t.Fatalf("loopback: got hop %d, want %d (nearer than ttlNearest)", hop, ttlNearest-1)
	}
	if probes.Load() != hopPaths {
		t.Fatalf("%d probes, want %d", probes.Load(), hopPaths)
	}
	if after := openFDs(t); after != before {
		t.Fatalf("%d fds open before, %d after", before, after)
	}
}

func TestH_ClosedConnIsMeasuredAgain(t *testing.T) {
	_, conn, _ := loopbackConn(t, &net.Dialer{})
	c := testConn(t, conn, &decoyOption{})
	delete(ttls.m, "k")
	conn.Close()
	c.autoTTL()
	if e := ttls.m["k"]; e.until.After(e.at) {
		t.Fatalf("a locally closed conn recorded the path as unmeasurable: hop %d for %v", e.hop, e.until.Sub(e.at))
	}
}

func TestH_Verdict(t *testing.T) {
	defer func(wait time.Duration) { decoyVerdictWait = wait }(decoyVerdictWait)
	decoyVerdictWait = 100 * time.Millisecond
	for _, c := range []struct {
		server string
		failed bool
	}{
		{"data", false},
		{"reset", true},
		{"close", true},
		{"silent", true},
		{"we close first", false},
	} {
		ln, conn, raw := loopbackConn(t, &net.Dialer{})
		d := testConn(t, conn, &decoyOption{})
		ttls.m["k"].fails = 1
		s := accept(t, ln)
		before := tcpInfo(raw)
		switch c.server {
		case "data":
			_, _ = s.Write([]byte("x"))
		case "reset":
			_ = s.(*net.TCPConn).SetLinger(0)
			s.Close()
		case "close":
			s.Close()
		case "we close first":
			d.Close()
		}
		d.verdict(before, before)
		e := ttls.m["k"]
		if failed := e.margin != ttlMargin; failed != c.failed || c.server == "data" && e.fails != 0 || c.server == "we close first" && e.fails != 1 {
			t.Errorf("server %s: entry %+v", c.server, e)
		}
	}
}

func TestH_WatchSeesAReachAfterClose(t *testing.T) {
	ln, conn, raw := loopbackConn(t, &net.Dialer{})
	s := accept(t, ln)
	c := testConn(t, conn, &decoyOption{})
	c.end = 5
	before := tcpInfo(raw)
	buf := make([]byte, 32)
	_, _ = conn.Write([]byte("decoy"))
	_, _ = s.Read(buf)
	_, _ = s.Write([]byte("answer to the decoy"))
	_, _ = conn.Read(buf)
	c.Close()
	c.Close()
	c.watchDecoy(before)
	if e := ttls.m["k"]; e.ttl() != 10 || e.fails != 0 {
		t.Fatalf("a reach seen after Close must lower the TTL and not count as a failure: TTL %d, fails %d", e.ttl(), e.fails)
	}
}

func TestH_WatchJudgesByTheDecoyBytes(t *testing.T) {
	before := &unix.TCPInfo{Bytes_acked: 1, Bytes_received: 1}
	for _, c := range []struct {
		name    string
		closing unix.TCPInfo
		want    int
	}{
		{"decoy acked, an alert still unacked", unix.TCPInfo{Bytes_acked: 1581, Unacked: 1, Bytes_received: 2800, State: unix.BPF_TCP_ESTABLISHED}, 10},
		{"decoy acked, then reset by the peer", unix.TCPInfo{Bytes_acked: 1581, Bytes_received: 2800, State: unix.BPF_TCP_CLOSE}, 10},
		{"decoy resent, then acked", unix.TCPInfo{Bytes_acked: 1581, Total_retrans: 1, Bytes_retrans: 292, Bytes_received: 2800, State: unix.BPF_TCP_ESTABLISHED}, 17},
		{"only a part of the decoy acked", unix.TCPInfo{Bytes_acked: 101, Unacked: 1, State: unix.BPF_TCP_ESTABLISHED}, 17},
	} {
		_, conn, _ := loopbackConn(t, &net.Dialer{})
		d := testConn(t, conn, &decoyOption{})
		d.end = 292
		conn.Close()
		d.closing.Store(&c.closing)
		d.watchDecoy(before)
		if got := ttls.m["k"].ttl(); got != c.want {
			t.Errorf("%s: TTL %d, want %d", c.name, got, c.want)
		}
	}
}

func TestH_ReadSpotsAnAnsweredDecoy(t *testing.T) {
	serverHello := func(sid byte) []byte {
		b := make([]byte, tlsSessionIDAt+1+32)
		b[0], b[tlsSessionIDAt] = tlsHandshakeRecord, 32
		b[tlsSessionIDAt+1] = sid
		return b
	}
	for _, c := range []struct {
		answer byte
		want   int
	}{{1, 17}, {2, 10}, {3, 17}} {
		ln, conn, _ := loopbackConn(t, &net.Dialer{})
		d := testConn(t, conn, &decoyOption{})
		sid := helloSessionID(serverHello(2))
		d.sid.Store(&sid)
		_, _ = accept(t, ln).Write(serverHello(c.answer))
		_, _ = io.ReadFull(d, make([]byte, len(serverHello(0))))
		if got := ttls.m["k"].ttl(); got != c.want {
			t.Errorf("ServerHello session ID %d: TTL %d, want %d", c.answer, got, c.want)
		}
	}
}

func TestH_PickDropChain(t *testing.T) {
	defer func(old *ttlCache) { ttls = old }(ttls)
	ttls = newTTLCache()
	until := time.Now().Add(ttlLifetime)
	ttls.m["near"] = &ttlEntry{hop: 3, margin: ttlMargin, at: time.Now(), until: until}
	ttls.m["far"] = &ttlEntry{hop: 19, margin: ttlMargin, at: time.Now(), until: until}
	ttls.m["md5 reached"] = &ttlEntry{hop: 3, margin: ttlMargin, at: time.Now(), until: until}
	ttls.m["md5 reached"].bad[dropMD5] = true
	ttls.m["both reached"] = &ttlEntry{hop: 3, margin: ttlMargin, at: time.Now(), until: until}
	ttls.m["both reached"].bad = [dropKinds]bool{dropOptions: true, dropMD5: true}
	defer func(old func() bool) { md5Supported = old }(md5Supported)
	for _, c := range []struct {
		key       string
		ipv6, md5 bool
		want      decoyDrop
		ok        bool
	}{
		{"far", false, true, ttlDrop(17), true},
		{"near", false, true, decoyDrop{kind: dropMD5}, true},
		{"near", false, false, decoyDrop{kind: dropOptions}, true},
		{"near", true, false, decoyDrop{}, false},
		{"md5 reached", false, true, decoyDrop{kind: dropOptions}, true},
		{"md5 reached", true, true, decoyDrop{}, false},
		{"both reached", false, true, decoyDrop{}, false},
	} {
		md5Supported = func() bool { return c.md5 }
		conn := &decoyConn{opt: &decoyOption{}, ipv6: c.ipv6, key: c.key}
		if got, ok := conn.pickDrop(); got != c.want || ok != c.ok {
			t.Errorf("%+v: got %v, %v", c, got, ok)
		}
	}
	for _, c := range []struct {
		drop decoyDrop
		ipv6 bool
		ok   bool
	}{
		{ttlDrop(5), true, true},
		{decoyDrop{kind: dropOptions}, false, true},
		{decoyDrop{kind: dropOptions}, true, false},
	} {
		conn := &decoyConn{opt: &decoyOption{drop: c.drop}, ipv6: c.ipv6}
		if got, ok := conn.pickDrop(); got != c.drop || ok != c.ok {
			t.Errorf("fixed %v, IPv6 %v: got %v, %v", c.drop, c.ipv6, got, ok)
		}
	}
}

func TestH_DecoySend(t *testing.T) {
	defer func(f func(string, int) (int, error)) { decoyMemfdCreate = f; decoyNoMemfd.Store(false) }(decoyMemfdCreate)
	for _, memfdErr := range []error{nil, unix.EPERM, unix.ENOSYS} {
		decoyNoMemfd.Store(false)
		decoyMemfdCreate = unix.MemfdCreate
		if memfdErr != nil {
			decoyMemfdCreate = func(string, int) (int, error) { return -1, memfdErr }
		}
		b, err := newDecoyBuffer([]byte("fake"))
		if err != nil {
			t.Fatal(err)
		}
		if (b.memfd >= 0) != (memfdErr == nil) || memfdErr != nil && b.pipe[0] < 0 || string(b.mem) != "fake" || decoyNoMemfd.Load() != (memfdErr != nil) {
			t.Fatalf("memfd_create error %v: memfd %d, pipe %v, remembered %v", memfdErr, b.memfd, b.pipe, decoyNoMemfd.Load())
		}
		b.close()

		ln, conn, raw := loopbackConn(t, &net.Dialer{})
		s := accept(t, ln)
		if wmemAlloc(raw) < 0 {
			t.Fatal("SO_MEMINFO is not readable")
		}
		ttlBefore, _ := ttlOf(raw)
		if _, err := conn.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		if _, err := decoySend(raw, nil, []byte("real"), []byte("fake"), ttlDrop(64), false); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 5)
		_ = s.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.ReadFull(s, got); err != nil || string(got[1:]) != "real" && string(got[1:]) != "fake" {
			t.Fatalf("memfd_create error %v: server got %q, %v", memfdErr, got, err)
		}
		if ttl, _ := ttlOf(raw); ttl != ttlBefore {
			t.Fatalf("TTL %d after the decoy, %d before", ttl, ttlBefore)
		}
	}
}

func ttlOf(raw syscall.RawConn) (ttl int, err error) {
	_ = raw.Control(func(fd uintptr) { ttl, err = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL) })
	return ttl, err
}

func TestH_NewConnRefuses(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	fastOpen, err := (&net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_FASTOPEN_CONNECT, 1) })
	}}).Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer fastOpen.Close()
	plain, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	pipe, other := net.Pipe()
	defer pipe.Close()
	defer other.Close()
	embed, _ := Parse("embed.example.com")
	for _, c := range []struct {
		name string
		conn net.Conn
		opt  *decoyOption
	}{
		{"tcpFastOpen", fastOpen, &decoyOption{decoy: "example.com", drop: ttlDrop(5)}},
		{"no socket below", pipe, &decoyOption{decoy: "example.com"}},
		{"embed", plain, embed},
	} {
		if _, err := NewConn(context.Background(), c.conn, c.opt, nil); err == nil {
			t.Errorf("%s must be refused", c.name)
		}
	}
}

func TestH_SpoofSendsUnchanged(t *testing.T) {
	saved := drops
	defer func() { drops = saved }()
	setFails := func(int, decoyDrop, net.IP, bool) (func(int) error, error) {
		return func(int) error { return nil }, unix.EPERM
	}
	h := hello(t, "real.example.org")
	md5 := decoyDrop{kind: dropMD5}
	for _, c := range []struct {
		name   string
		opt    decoyOption
		data   []byte
		failed bool
	}{
		{"drop setup fails", decoyOption{decoy: "a.com", drop: md5}, h, false},
		{"strict, drop setup fails", decoyOption{decoy: "a.com", drop: md5, strict: true}, h, true},
		{"no server name", decoyOption{decoy: "a.com", drop: md5}, []byte("GET / HTTP/1.1\r\n\r\n"), false},
	} {
		drops[dropMD5].usable = func(bool) bool { return true }
		drops[dropMD5].set = setFails
		ln, conn, _ := loopbackConn(t, &net.Dialer{})
		s := accept(t, ln)
		n, err := testConn(t, conn, &c.opt).Write(c.data)
		if c.failed {
			if err == nil {
				t.Errorf("%s: a decoy that can't be sent must close the connection", c.name)
			}
			continue
		}
		got := make([]byte, len(c.data))
		_ = s.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, rerr := io.ReadFull(s, got); n != len(c.data) || err != nil || rerr != nil || string(got) != string(c.data) {
			t.Errorf("%s: wrote %d of %d (%v), the server read %v", c.name, n, len(c.data), err, rerr)
		}
	}
}

func TestH_RestoreFailureClosesTheConnection(t *testing.T) {
	saved := drops
	defer func() { drops = saved }()
	drops[dropMD5].usable = func(bool) bool { return true }
	drops[dropMD5].set = func(int, decoyDrop, net.IP, bool) (func(int) error, error) {
		return func(int) error { return unix.EPERM }, nil
	}
	ln, conn, _ := loopbackConn(t, &net.Dialer{})
	accept(t, ln)
	c := testConn(t, conn, &decoyOption{decoy: "a.com", drop: decoyDrop{kind: dropMD5}})
	if _, err := c.Write(hello(t, "real.example.org")); err == nil {
		t.Fatal("a socket left with the decoy's drop must not be used")
	}
	if _, err := conn.Write([]byte("x")); err == nil {
		t.Fatal("the connection is still open")
	}
}
