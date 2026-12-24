package linkspread

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

var (
	hWifi     = Link{Name: "wlan0", Index: 1, Default: true, IPv4: true}
	hCellular = Link{Name: "rmnet0", Index: 2, IPv4: true}
	hServer   = M.ParseSocksaddrHostPort("203.0.113.1", 443)
)

type hClock struct {
	access sync.Mutex
	at     time.Time
}

func (c *hClock) now() time.Time {
	c.access.Lock()
	defer c.access.Unlock()
	return c.at
}

func (c *hClock) pass(d time.Duration) {
	c.access.Lock()
	defer c.access.Unlock()
	c.at = c.at.Add(d)
}

func hNewPool() (*Pool, *hClock) {
	pool, clock := NewPool(), &hClock{at: time.Now()}
	pool.now = clock.now
	return pool, clock
}

// hDialer opens pipes, and keeps their server ends.
type hDialer struct {
	access  sync.Mutex
	errs    map[int]error
	hang    map[int]bool
	servers map[int]net.Conn // by link: on a slow machine both are dialed
	dialed  []int
}

func (d *hDialer) dial(ctx context.Context, link Link) (net.Conn, error) {
	d.access.Lock()
	d.dialed = append(d.dialed, link.Index)
	err, hang := d.errs[link.Index], d.hang[link.Index]
	d.access.Unlock()
	if hang {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(200 * time.Millisecond):
			return nil, errors.New("timeout")
		}
	}
	if err != nil {
		return nil, err
	}
	client, server := net.Pipe()
	d.access.Lock()
	if d.servers == nil {
		d.servers = make(map[int]net.Conn)
	}
	d.servers[link.Index] = server
	d.access.Unlock()
	return client, nil
}

func hOpen(t *testing.T, p *Pool, d *hDialer) *Conn {
	t.Helper()
	conn, err := p.Dial(context.Background(), []Link{hWifi, hCellular}, hServer, 20*time.Millisecond, d.dial)
	require.NoError(t, err)
	return conn.(*Conn)
}

func TestH_SpreadUsesEveryLink(t *testing.T) {
	pool, _ := hNewPool()
	dialer := &hDialer{}
	count := make(map[int]int)
	var conns []*Conn
	for range 10 {
		conn := hOpen(t, pool, dialer)
		count[conn.link]++
		conns = append(conns, conn)
	}
	require.Equal(t, map[int]int{1: 5, 2: 5}, count)
	// the connections of one link end: it gets the next ones, until both have as many
	for _, conn := range conns {
		if conn.link == 2 {
			conn.Close()
			conn.Close() // counted once
		}
	}
	for range 5 {
		require.Equal(t, 2, hOpen(t, pool, dialer).link)
	}
	require.Equal(t, map[int]int{1: 5, 2: 5}, pool.active)
}

// A link that does not reach the server costs nothing after the first try, and is tried again.
func TestH_SpreadLeavesALinkThatFails(t *testing.T) {
	for name, dialer := range map[string]*hDialer{
		"refused": {errs: map[int]error{2: errors.New("no route")}},
		"silent":  {hang: map[int]bool{2: true}},
	} {
		t.Run(name, func(t *testing.T) {
			pool, clock := hNewPool()
			for range 2 {
				require.Equal(t, 1, hOpen(t, pool, dialer).link)
			}
			key := failureKey{2, hServer}
			require.Eventually(t, func() bool {
				pool.access.Lock()
				defer pool.access.Unlock()
				return pool.failures[key] != nil && pool.active[2] == 0
			}, time.Second, 5*time.Millisecond)
			dialer.access.Lock()
			dialer.dialed = nil
			dialer.access.Unlock()
			for range 5 {
				hOpen(t, pool, dialer)
			}
			require.NotContains(t, dialer.dialed, 2)
			clock.pass(penaltyMin + time.Second)
			dialer.access.Lock()
			dialer.errs, dialer.hang = nil, nil
			dialer.access.Unlock()
			require.Equal(t, 2, hOpen(t, pool, dialer).link)
		})
	}
}

// No link reaches a server that is down: that is not held against the links.
func TestH_SpreadServerDown(t *testing.T) {
	pool, _ := hNewPool()
	down := errors.New("refused")
	dialer := &hDialer{errs: map[int]error{1: down, 2: down}}
	_, err := pool.Dial(context.Background(), []Link{hWifi, hCellular}, hServer, 0, dialer.dial)
	require.ErrorIs(t, err, down)
	require.Empty(t, pool.failures)
	require.Empty(t, pool.active)
}

func TestH_SpreadCancelled(t *testing.T) {
	pool, _ := hNewPool()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	dialer := &hDialer{hang: map[int]bool{1: true, 2: true}}
	_, err := pool.Dial(ctx, []Link{hWifi, hCellular}, hServer, 10*time.Millisecond, dialer.dial)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Eventually(t, func() bool {
		pool.access.Lock()
		defer pool.access.Unlock()
		return len(pool.active) == 0
	}, time.Second, 5*time.Millisecond)
	require.Empty(t, pool.failures)
}

// A filter that lets the handshake through and then resets the connection, or never answers.
func TestH_SpreadLinkFilteredAfterTheHandshake(t *testing.T) {
	test := func(name string, answer bool, end func(conn *Conn, server net.Conn, clock *hClock), failed bool) {
		t.Run(name, func(t *testing.T) {
			pool, clock := hNewPool()
			dialer := &hDialer{}
			conn := hOpen(t, pool, dialer)
			dialer.access.Lock()
			server := dialer.servers[conn.link]
			dialer.access.Unlock()
			go func() {
				io.ReadFull(server, make([]byte, 5))
				if answer {
					server.Write([]byte("hi"))
				}
			}()
			_, err := conn.Write([]byte("hello"))
			require.NoError(t, err)
			if answer {
				_, err = conn.Read(make([]byte, 2))
				require.NoError(t, err)
			}
			end(conn, server, clock)
			conn.Close()
			require.Equal(t, failed, pool.failures[failureKey{conn.link, hServer}] != nil)
		})
	}
	reset := func(conn *Conn, server net.Conn, _ *hClock) {
		server.Close()
		conn.Read(make([]byte, 1))
	}
	wait := func(_ *Conn, _ net.Conn, clock *hClock) { clock.pass(silentAfter) }
	test("reset", false, reset, true)
	test("silent", false, wait, true)
	test("given up at once", false, func(*Conn, net.Conn, *hClock) {}, false)
	test("answered, then reset", true, reset, false)
	test("read around", false, func(conn *Conn, _ net.Conn, clock *hClock) {
		conn.ReaderReplaceable()
		clock.pass(silentAfter)
	}, false)
}

func TestH_SpreadClosesTheConnectionsOfALostLink(t *testing.T) {
	pool, _ := hNewPool()
	dialer := &hDialer{}
	first, second := hOpen(t, pool, dialer), hOpen(t, pool, dialer)
	pool.LinksChanged(func(index int) bool { return index == first.link })
	_, err := second.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.Len(t, pool.conns, 1)
	require.Equal(t, map[int]int{first.link: 1}, pool.active)
	require.Empty(t, pool.failures)
}

func TestH_SpreadAddresses(t *testing.T) {
	for address, spread := range map[string]bool{
		"8.8.8.8": true, "2606:4700::1": true, "::ffff:8.8.8.8": true,
		"192.168.1.1": false, "100.64.0.1": false, "127.0.0.1": false, "fe80::1": false, "fd00::1": false,
	} {
		require.Equal(t, spread, Spreadable(netip.MustParseAddr(address)), address)
	}
	ipv4, ipv6 := Families(control.Interface{Addresses: []netip.Prefix{
		netip.MustParsePrefix("169.254.1.1/16"), netip.MustParsePrefix("fe80::1/64"),
	}})
	require.False(t, ipv4 || ipv6)
}
