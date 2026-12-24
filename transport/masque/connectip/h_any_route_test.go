package connectip

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/quicvarint"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/ipv4"
)

// hUDP is an IPv4 packet with a valid header, whose addresses no capsule named.
func hUDP(t *testing.T) []byte {
	return append(marshalIPv4Header(t, &ipv4.Header{
		Version: 4, Len: 20, TTL: 64, Protocol: 17,
		Src: net.IPv4(172, 16, 0, 2), Dst: net.IPv4(1, 1, 1, 1),
	}), 1, 2, 3, 4)
}

// WARP announces neither routes nor addresses, and a packet that the netstack passed on must reach
// it: also an ICMP error (over HTTP/2 the source dropped every one), and one whose IPv4 checksum was
// left empty.
func TestH_AnyRouteSends(t *testing.T) {
	quoted := hUDP(t)
	binary.BigEndian.PutUint16(quoted[2:], uint16(len(quoted)))
	icmp4, err := composeICMPTooLargePacket(quoted, 1280)
	require.NoError(t, err)
	quoted6 := append(bytes.Clone(ipv6Header), 1, 2, 3, 4)
	quoted6[5] = 4
	icmp6, err := composeICMPTooLargePacket(quoted6, 1280)
	require.NoError(t, err)
	noChecksum := hUDP(t)
	noChecksum[10], noChecksum[11] = 0, 0
	for name, packet := range map[string][]byte{
		"UDP": hUDP(t), "no checksum": noChecksum, "ICMP error": icmp4, "ICMPv6 error": icmp6,
	} {
		for _, datagramOnly := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				var sent []byte
				conn := newConn(&mockStream{sendDatagram: func(b []byte) error {
					sent = bytes.Clone(b)
					return nil
				}}, nil, datagramOnly, true)
				defer conn.Close()
				expected := bytes.Clone(packet)
				if packet[0]>>4 == 4 {
					expected[8]--
					binary.BigEndian.PutUint16(expected[10:], calculateIPv4Checksum(expected[:20]))
				} else {
					expected[7]--
				}
				answer, err := conn.WritePacket(bytes.Clone(packet))
				require.NoError(t, err)
				require.Empty(t, answer)
				require.Equal(t, append([]byte{0}, expected...), sent)
				sent = nil
				_, err = conn.WritePacketBuffer(append([]byte{9, 9, 9}, packet...), 3, len(packet))
				require.NoError(t, err)
				require.Equal(t, append([]byte{0}, expected...), sent)
			})
		}
	}
}

// What is no IP packet is dropped, and one that has no hops left, without a panic.
func TestH_AnyRouteDropsGarbage(t *testing.T) {
	expired := hUDP(t)
	expired[8] = 1
	longHeader := hUDP(t)
	longHeader[0] = 0x4f
	shortHeader := hUDP(t)
	shortHeader[0] = 0x44
	incoming := make(chan []byte, 16)
	conn := newConn(&mockStream{datagrams: incoming, sendDatagram: func(b []byte) error {
		t.Errorf("sent %x", b)
		return nil
	}}, nil, false, true)
	defer conn.Close()
	for _, packet := range [][]byte{{}, {0x45}, {0x60, 0}, bytes.Repeat([]byte{0x15}, 40), longHeader, shortHeader, expired} {
		_, err := conn.WritePacket(packet)
		require.NoError(t, err)
		if !bytes.Equal(packet, expired) { // the hops are the sender's business
			incoming <- append([]byte{0}, packet...)
		}
	}
	incoming <- append([]byte{0}, hUDP(t)...)
	packet, err := conn.ReadPacketZeroCopy()
	require.NoError(t, err)
	require.Equal(t, hUDP(t), packet)
}

// The peer's addresses and routes have no use with any route allowed, so they end no tunnel: the
// source closed it at the 129th address assignment that nobody read, and at a route it finds wrong.
func TestH_AnyRouteIgnoresCapsules(t *testing.T) {
	var capsules []byte
	for range 3 * maxQueuedCapsules {
		capsules = (&addressAssignCapsule{AssignedAddresses: []AssignedAddress{{IPPrefix: netip.MustParsePrefix("172.16.0.2/32")}}}).append(capsules)
	}
	capsules = (&routeAdvertisementCapsule{IPAddressRanges: []IPRoute{
		{StartIP: netip.MustParseAddr("10.0.0.0"), EndIP: netip.MustParseAddr("10.0.0.9")},
		{StartIP: netip.MustParseAddr("10.0.0.5"), EndIP: netip.MustParseAddr("10.0.0.7")}, // inside the first
	}}).append(capsules)
	read := make(chan struct{})
	stream := &hSignalStream{mockStream: mockStream{reading: capsules, toRead: make(chan []byte)}, drained: read}
	conn := newConn(stream, nil, false, true)
	defer conn.Close()
	select {
	case <-read:
	case <-time.After(5 * time.Second):
		t.Fatal("the capsules were not read")
	}
	require.NoError(t, conn.ctx.Err())
	_, err := conn.WritePacket(hUDP(t))
	require.NoError(t, err)
}

// hSignalStream closes drained when everything was read and handled: at the next read.
type hSignalStream struct {
	mockStream
	drained chan struct{}
}

func (s *hSignalStream) Read(p []byte) (int, error) {
	if len(s.reading) == 0 {
		close(s.drained)
	}
	return s.mockStream.Read(p)
}

// A read that fails since the stream ended is a CloseError at once, with the reason in it: the tunnel
// reconnects on that, and logged any other error again and again.
func TestH_ReadErrorIsCloseError(t *testing.T) {
	reason := &quic.IdleTimeoutError{}
	conn := newConn(&hFailingStream{err: reason}, nil, true, true)
	_, err := conn.ReadPacketZeroCopy()
	var closeErr *CloseError
	require.ErrorAs(t, err, &closeErr)
	require.True(t, closeErr.Remote)
	require.ErrorIs(t, err, net.ErrClosed)
	require.ErrorContains(t, err, reason.Error())
	require.NoError(t, conn.Close())
	_, err = conn.ReadPacketZeroCopy()
	require.ErrorAs(t, err, &closeErr)
	require.False(t, closeErr.Remote)
}

type hFailingStream struct {
	mockStream
	err error
}

func (s *hFailingStream) ReceiveDatagram(context.Context) ([]byte, error) { return nil, s.err }

// Packets over HTTP/2 arrive whole however the DATA frames cut them, up to the largest IP packet.
func TestH_H2ReceivesAnyCut(t *testing.T) {
	sizes := []int{1, 20, 63, 64, 1280, 9000, hReadBufferSize - 1, hReadBufferSize, 40000, hMaxPacketSize, 28}
	var wire []byte
	for i, size := range sizes {
		wire = append(wire, buildCapsule(7, make([]byte, i*9000))...) // unknown, skipped
		wire = append(wire, buildCapsule(h2DatagramCapsuleType, bytes.Repeat([]byte{byte(i + 1)}, size))...)
	}
	for _, cut := range []int{7, 1000, 16384, len(wire)} {
		stream := &h2DatagramStream{responseBody: io.NopCloser(&hCutReader{data: wire, cut: cut})}
		for i, size := range sizes {
			packet, err := stream.ReceiveDatagram(t.Context())
			require.NoError(t, err)
			require.Equal(t, append([]byte{0}, bytes.Repeat([]byte{byte(i + 1)}, size)...), packet)
		}
		_, err := stream.ReceiveDatagram(t.Context())
		require.ErrorIs(t, err, io.EOF)
	}
}

type hCutReader struct {
	data []byte
	cut  int
}

func (r *hCutReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p[:min(len(p), r.cut)], r.data)
	r.data = r.data[n:]
	return n, nil
}

// A capsule larger than any packet is refused; the source collected it in memory whatever its size.
func TestH_H2RefusesHugePacket(t *testing.T) {
	announced := quicvarint.Append(quicvarint.Append(nil, h2DatagramCapsuleType), 1<<40)
	stream := &h2DatagramStream{responseBody: io.NopCloser(io.MultiReader(bytes.NewReader(announced), hZeros{}))}
	_, err := stream.ReceiveDatagram(t.Context())
	require.ErrorContains(t, err, "datagram capsule of")

	cutShort := buildCapsule(h2DatagramCapsuleType, make([]byte, 100))[:50]
	stream = &h2DatagramStream{responseBody: io.NopCloser(bytes.NewReader(cutShort))}
	_, err = stream.ReceiveDatagram(t.Context())
	require.True(t, errors.Is(err, io.ErrUnexpectedEOF), err)
}

type hZeros struct{}

func (hZeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}
