package portroam

import (
	"context"
	"hash/fnv"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// site is WARP behind the filter: machines that know the session only when it was made with them, and flows that end
// after cut bytes, both ways together. It is the dialer and the packet connection to it.
type site struct {
	N.Dialer
	machines uint32
	cut      int

	access   sync.Mutex
	used     map[netip.AddrPort]int
	session  uint32
	answers  chan packet
	arrived  int
	lastFlow netip.AddrPort
	closed   chan struct{}
	once     sync.Once
}

func (s *site) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) { return s, nil }

func (s *site) machine(server netip.AddrPort) uint32 {
	h := fnv.New32a()
	h.Write([]byte(server.String()))
	return (h.Sum32() >> 7) % s.machines
}

func (s *site) WriteTo(p []byte, to net.Addr) (int, error) {
	server := to.(*net.UDPAddr).AddrPort()
	s.access.Lock()
	defer s.access.Unlock()
	if s.used[server] += len(p); s.used[server] > s.cut {
		return len(p), nil
	}
	if p[0] == 1 {
		s.session = s.machine(server)
	} else if s.machine(server) != s.session {
		return len(p), nil
	}
	s.arrived++
	s.lastFlow = server
	if s.used[server] += len(p); s.used[server] <= s.cut { // each packet is answered with as much
		select {
		case s.answers <- packet{append([]byte(nil), p...), net.UDPAddrFromAddrPort(server)}:
		default:
		}
	}
	return len(p), nil
}

func (s *site) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case answer := <-s.answers:
		return copy(p, answer.data), answer.from, nil
	case <-s.closed:
		return 0, nil, net.ErrClosed
	}
}

func (s *site) Close() error                     { s.once.Do(func() { close(s.closed) }); return nil }
func (s *site) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (s *site) SetDeadline(time.Time) error      { return nil }
func (s *site) SetReadDeadline(time.Time) error  { return nil }
func (s *site) SetWriteDeadline(time.Time) error { return nil }

// A session carries many times what the filter allows one flow, and the tunnel sees one server all the time.
func TestH_SessionOutlastsItsFlows(t *testing.T) {
	line := &site{machines: 15, cut: 44 << 10, used: make(map[netip.AddrPort]int), answers: make(chan packet, 1000), closed: make(chan struct{})}
	server := netip.MustParseAddrPort("162.159.192.1:2408")
	roamer := new(Roamer)
	tunnel, err := roamer.Dialer(line).ListenPacket(t.Context(), M.SocksaddrFromNetIP(server))
	require.NoError(t, err)
	defer tunnel.Close()
	to := net.UDPAddrFromAddrPort(server)
	roamer.SetProbe(func() error {
		_, err := tunnel.WriteTo(append([]byte{4}, make([]byte, probeWire-1)...), to)
		return err
	})
	initiation := append([]byte{1}, make([]byte, initiationLen-1)...)
	_, err = tunnel.WriteTo(initiation, to)
	require.NoError(t, err)
	received := 0
	go func() {
		data := append([]byte{4}, make([]byte, 999)...)
		for t.Context().Err() == nil {
			if _, err := tunnel.WriteTo(data, to); err != nil {
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	buffer := make([]byte, 2000)
	deadline := time.Now().Add(20 * time.Second)
	for received < 2<<20 {
		require.True(t, time.Now().Before(deadline), "only %d bytes came, over %d flows", received, roamer.Moves())
		n, from, err := tunnel.ReadFrom(buffer)
		require.NoError(t, err)
		require.Equal(t, server.String(), from.String())
		received += n
	}
	probes, answered := roamer.Stats()
	require.Greater(t, roamer.Moves(), int64(20))
	require.Less(t, answered, probes/5)
	require.NoError(t, tunnel.Close())
	_, _, err = tunnel.ReadFrom(buffer)
	for err == nil { // what had arrived
		_, _, err = tunnel.ReadFrom(buffer)
	}
	require.ErrorIs(t, err, net.ErrClosed)
}

// A question is as long as conn expects, and valid DNS with padding.
func TestH_Question(t *testing.T) {
	q := question(7)
	require.Len(t, q, ProbeSize-28)
	require.Equal(t, []byte{0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1}, q[:12])
}

// restingSite is a site behind a mobile network: a flow that was not used for a while gets another mapping there, and so
// reaches another machine. Like WARP it does not answer keepalives.
type restingSite struct {
	*site
	forgets time.Duration
	usedAt  map[netip.AddrPort]time.Time
	sent    int
}

func (s *restingSite) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return s, nil
}

func (s *restingSite) WriteTo(p []byte, to net.Addr) (int, error) {
	server := to.(*net.UDPAddr).AddrPort()
	s.access.Lock()
	s.sent++
	usedAt, known := s.usedAt[server]
	forgotten := known && time.Since(usedAt) > s.forgets
	if !forgotten {
		s.usedAt[server] = time.Now()
	}
	s.access.Unlock()
	if forgotten || len(p) == keepaliveLen {
		return len(p), nil
	}
	return s.site.WriteTo(p, to)
}

func (s *restingSite) packets() int {
	s.access.Lock()
	defer s.access.Unlock()
	return s.sent
}

// settled waits until nothing is sent any more.
func (s *restingSite) settled(t *testing.T) int {
	t.Helper()
	for last, since := s.packets(), time.Now(); time.Since(since) < 5*time.Second; {
		time.Sleep(500 * time.Millisecond)
		if now := s.packets(); now == last {
			return now
		} else {
			last = now
		}
	}
	t.Fatal("it sends without end")
	return 0
}

func restingTunnel(t *testing.T, machines uint32) (*restingSite, net.PacketConn, func(size int)) {
	line := &restingSite{
		site:    &site{machines: machines, cut: 44 << 10, used: make(map[netip.AddrPort]int), answers: make(chan packet, 1000), closed: make(chan struct{})},
		forgets: 1500 * time.Millisecond, usedAt: make(map[netip.AddrPort]time.Time),
	}
	server := netip.MustParseAddrPort("162.159.192.1:2408")
	roamer := new(Roamer)
	tunnel, err := roamer.Dialer(line).ListenPacket(t.Context(), M.SocksaddrFromNetIP(server))
	require.NoError(t, err)
	t.Cleanup(func() { tunnel.Close() })
	write := func(size int) error {
		_, err := tunnel.WriteTo(append([]byte{4}, make([]byte, size-1)...), net.UDPAddrFromAddrPort(server))
		return err
	}
	roamer.SetProbe(func() error { return write(probeWire) })
	_, err = tunnel.WriteTo(append([]byte{1}, make([]byte, initiationLen-1)...), net.UDPAddrFromAddrPort(server))
	require.NoError(t, err)
	return line, tunnel, func(size int) { require.NoError(t, write(size)) }
}

func forTest(t *testing.T, value *time.Duration, test time.Duration) {
	saved := *value
	*value = test
	t.Cleanup(func() { *value = saved })
}

// A phone nobody uses sends its keepalives and nothing more, over one flow, which is there when it is used again. Each
// keepalive had the flows left and others looked for with 180 packets (hiddify-app #3147).
func TestH_SessionAtRestSendsItsKeepalivesOnly(t *testing.T) {
	forTest(t, &restAfter, 300*time.Millisecond)
	line, tunnel, send := restingTunnel(t, 15)
	received := make(chan struct{}, 1000)
	go func() {
		buffer := make([]byte, 2000)
		for {
			if _, _, err := tunnel.ReadFrom(buffer); err != nil {
				return
			}
			received <- struct{}{}
		}
	}()
	for range 300 {
		send(1000)
		time.Sleep(time.Millisecond)
	}
	before := line.settled(t)
	for range 20 {
		send(keepaliveLen)
		time.Sleep(200 * time.Millisecond)
	}
	require.Equal(t, before+20, line.packets())
	for len(received) > 0 {
		<-received
	}
	send(1000)
	select {
	case <-received:
	case <-time.After(deadAfter / 2):
		t.Fatal("the flow that was kept does not carry the first packet")
	}
}

// Where no other address leads to the session, the probes end until the tunnel asks for something again.
func TestH_ProbesInVainEndWithTheDemand(t *testing.T) {
	forTest(t, &probeRest, 100*time.Millisecond)
	line, tunnel, send := restingTunnel(t, 1<<30)
	go func() {
		buffer := make([]byte, 2000)
		for {
			if _, _, err := tunnel.ReadFrom(buffer); err != nil {
				return
			}
		}
	}()
	for range 60 { // more than the filter lets one flow carry
		send(1000)
		time.Sleep(time.Millisecond)
	}
	before := line.settled(t)
	time.Sleep(time.Second)
	require.Equal(t, before, line.packets())
	send(1000)
	require.Greater(t, line.settled(t), before+probeMost, "it is asked for again")
}
