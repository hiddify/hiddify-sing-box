package portrotate

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing-wireguard/hiddify"
	"github.com/sagernet/sing-wireguard/udp"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// line is a filter that drops a UDP flow after cut packets, both ways together.
type line struct {
	N.Dialer
	cut int

	access sync.Mutex
	flows  []*flow
}

type flow struct {
	net.PacketConn
	cut     int32
	packets atomic.Int32
	closed  atomic.Bool
	first   []byte
}

func (l *line) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	f := &flow{PacketConn: conn, cut: int32(l.cut)}
	l.access.Lock()
	defer l.access.Unlock()
	l.flows = append(l.flows, f)
	return f, nil
}

func (l *line) count() (all, open int) {
	l.access.Lock()
	defer l.access.Unlock()
	for _, f := range l.flows {
		if !f.closed.Load() {
			open++
		}
	}
	return len(l.flows), open
}

func (f *flow) WriteTo(p []byte, to net.Addr) (int, error) {
	if f.packets.Add(1) == 1 {
		f.first = append([]byte(nil), p...)
	}
	if f.packets.Load() > f.cut {
		return len(p), nil
	}
	return f.PacketConn.WriteTo(p, to)
}

func (f *flow) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, from, err := f.PacketConn.ReadFrom(p)
		if err != nil || f.packets.Add(1) <= f.cut {
			return n, from, err
		}
	}
}

func (f *flow) Close() error {
	f.closed.Store(true)
	return f.PacketConn.Close()
}

type tunnel struct {
	line   *line
	client *wireguard.Device[struct{}]
	got    chan uint32
	from   netip.Addr
	to     netip.Addr
}

func newTunnel(t *testing.T, cut, limit int, noise hiddify.FakePacketOptions) *tunnel {
	tun := &tunnel{line: &line{cut: cut}, got: make(chan uint32, 1024), from: netip.MustParseAddr("fd00::1"), to: netip.MustParseAddr("fd00::2")}
	key := func() (private, public [32]byte) {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		require.NoError(t, err)
		return [32]byte(k.Bytes()), [32]byte(k.PublicKey().Bytes())
	}
	clientKey, clientPublic := key()
	serverKey, serverPublic := key()
	var server *wireguard.Device[struct{}]
	device := func(key [32]byte, inbound func(packet []byte)) *wireguard.Device[struct{}] {
		d, err := wireguard.NewDevice(wireguard.Options[struct{}]{
			Logger: logger.NOP(), PrivateKey: key, MTU: 1280, Workers: 1,
			WriteInbound: func(_ *wireguard.Peer[struct{}], packets []*buf.Buffer) error {
				defer buf.ReleaseMulti(packets)
				for _, packet := range packets {
					inbound(packet.Bytes())
				}
				return nil
			},
		})
		require.NoError(t, err)
		return d
	}
	server = device(serverKey, func(packet []byte) { // answers each packet
		tun.write(server, tun.to, tun.from, binary.BigEndian.Uint32(packet[40:]))
	})
	tun.client = device(clientKey, func(packet []byte) { tun.got <- binary.BigEndian.Uint32(packet[40:]) })

	serverTransport := udp.NewTransport(udp.Options{Device: server, Logger: logger.NOP(), OnListenerError: func(context.Context, error) {}})
	port, err := serverTransport.Bind(t.Context(), 0)
	require.NoError(t, err)
	require.NoError(t, server.SetPeers([]wireguard.PeerOptions{{
		PublicKey: clientPublic, AllowedIPs: []netip.Prefix{netip.PrefixFrom(tun.from, 128)}, Endpoint: serverTransport.Endpoint(M.Socksaddr{}, [3]byte{}),
	}}, nil))
	server.Start()

	var peer atomic.Pointer[wireguard.Peer[struct{}]]
	link := udp.NewLink(t.Context(), tun.client, udp.Options{Logger: logger.NOP(), Noise: noise, UDPDetour: Dialer(tun.line, limit, func() { peer.Load().Rekey() })}, 0)
	require.NoError(t, tun.client.SetPeers([]wireguard.PeerOptions{{
		PublicKey: serverPublic, AllowedIPs: []netip.Prefix{netip.PrefixFrom(tun.to, 128)},
		Endpoint: link.Endpoint(M.ParseSocksaddrHostPort("127.0.0.1", port), [3]byte{}),
	}}, func(_ int, p *wireguard.Peer[struct{}]) { peer.Store(p) }))
	require.NoError(t, link.Start())
	t.Cleanup(func() {
		link.Close()
		serverTransport.Close()
	})
	return tun
}

func (tun *tunnel) write(device *wireguard.Device[struct{}], from, to netip.Addr, number uint32) {
	packet := device.NewPacket(100)
	data := packet.Extend(100)
	clear(data)
	data[0], data[5], data[6], data[7] = 0x60, 60, 253, 64
	copy(data[8:], from.AsSlice())
	copy(data[24:], to.AsSlice())
	binary.BigEndian.PutUint32(data[40:], number)
	buf.ReleaseMulti(device.WriteBuffers([]*buf.Buffer{packet}))
}

// ask sends each number until it is answered, as TCP would.
func (tun *tunnel) ask(t *testing.T, count int) (repeated int) {
	for number := range uint32(count) {
		time.Sleep(2 * time.Millisecond) // else it goes on for hundreds of packets while the server refuses a handshake
		for try := 0; ; try++ {
			require.Less(t, try, 100, "number %d is never answered", number)
			tun.write(tun.client, tun.from, tun.to, number)
			timeout := time.After(100 * time.Millisecond)
			for answered := false; !answered; {
				select {
				case got := <-tun.got:
					answered = got == number
				case <-timeout:
					repeated++
					answered = true
					goto again
				}
			}
			break
		again:
		}
	}
	return repeated
}

// A line that cuts each flow after 100 packets carries a session that goes on from a new port in time.
func TestH_RotatesBeforeTheCut(t *testing.T) {
	tun := newTunnel(t, 100, 30, hiddify.FakePacketOptions{})
	started := time.Now()
	require.Less(t, tun.ask(t, 600), 60)
	require.Less(t, time.Since(started), 20*time.Second)
	flows, _ := tun.line.count()
	require.GreaterOrEqual(t, flows, 600/50)
	for _, f := range tun.line.flows[:flows-1] {
		require.EqualValues(t, 1, f.first[0], "a flow does not start with a handshake")
		require.Less(t, f.packets.Load(), int32(100))
	}
	time.Sleep(linger + time.Second)
	_, open := tun.line.count()
	require.Equal(t, 1, open, "old ports stay open")
}

// A flow that was cut all the same is left after a second, not after the 15 of WireGuard.
func TestH_LeavesAFlowThatWasCut(t *testing.T) {
	tun := newTunnel(t, 100, 100000, hiddify.FakePacketOptions{})
	started := time.Now()
	tun.ask(t, 200)
	require.Less(t, time.Since(started), 12*time.Second)
	flows, _ := tun.line.count()
	require.GreaterOrEqual(t, flows, 4)
}

// The noise goes out on the port of the handshake that follows it.
func TestH_NoiseOnTheNewPort(t *testing.T) {
	tun := newTunnel(t, 1000, 20, hiddify.FakePacketOptions{Enabled: true, Packets: []string{"<b 0x0506070809>"}})
	tun.ask(t, 60)
	flows, _ := tun.line.count()
	require.GreaterOrEqual(t, flows, 3)
	for _, f := range tun.line.flows[:flows-1] {
		require.Equal(t, []byte{5, 6, 7, 8, 9}, f.first)
	}
}

func TestH_CloseEndsAll(t *testing.T) {
	l := &line{cut: 1000}
	conn, err := Dialer(l, 1, func() {}).ListenPacket(t.Context(), M.ParseSocksaddr("127.0.0.1:9"))
	require.NoError(t, err)
	done := make(chan error)
	go func() {
		_, _, err := conn.ReadFrom(make([]byte, 10))
		done <- err
	}()
	require.NoError(t, conn.Close())
	require.ErrorIs(t, <-done, net.ErrClosed)
	_, open := l.count()
	require.Zero(t, open)
	_, err = conn.WriteTo(make([]byte, 148), &net.UDPAddr{})
	require.Error(t, err)
}
