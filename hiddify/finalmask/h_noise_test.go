package finalmask

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// hNoiseConn keeps the packets written to it.
type hNoiseConn struct {
	net.PacketConn
	packets [][]byte
}

func (c *hNoiseConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.packets = append(c.packets, bytes.Clone(p))
	return len(p), nil
}

// The noise items of GFW-knocker's Xray-core with "gen" and "count" went out as one empty packet each
// (hiddify-core#317).
func TestH_NoiseGeneratorAndCount(t *testing.T) {
	server := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}
	payload := []byte("the first packet")
	// sent is what goes out before payload.
	sent := func(settings string) [][]byte {
		masks, err := Build(parseOptions(t, `{"udp":[{"type":"noise","settings":`+settings+`}]}`))
		require.NoError(t, err)
		raw := &hNoiseConn{}
		conn, err := masks.udp[0].WrapPacketConnClient(t.Context(), raw, nil, nil)
		require.NoError(t, err)
		n, err := conn.WriteTo(payload, server)
		require.NoError(t, err)
		require.Equal(t, len(payload), n)
		last := len(raw.packets) - 1
		require.Equal(t, payload, raw.packets[last])
		noise := raw.packets[:last:last]
		// only the first packet to an address has noise before it
		_, err = conn.WriteTo(payload, server)
		require.NoError(t, err)
		require.Len(t, raw.packets, last+2)
		return noise
	}

	require.Len(t, sent(`{"noise":[{"gen":"quicinit"}]}`), 1)
	for gen, start := range map[string][]byte{"stun": {0, 1}, "sip": []byte("OPTIONS sip:"), "quicinit": {0xc3, 0x6b, 0x33, 0x43, 0xcf}} {
		packets := sent(`{"noise":[{"gen":"` + gen + `","count":2}]}`)
		require.Len(t, packets, 2, gen)
		require.True(t, bytes.HasPrefix(packets[0], start), gen)
		require.NotEqual(t, packets[0], packets[1], gen)
	}
	for _, gen := range []string{"rtp", "srtp"} {
		require.Len(t, sent(`{"noise":[{"gen":"`+gen+`"}]}`), 3, gen) // fewer are no stream
		packets := sent(`{"noise":[{"gen":"` + gen + `","count":6}]}`)
		require.Len(t, packets, 6, gen)
		require.Equal(t, binary.BigEndian.Uint16(packets[0][2:])+5, binary.BigEndian.Uint16(packets[5][2:]), gen)
	}
	packets := sent(`{"noise":[{"gen":"quicv1","rand":20,"randRange":"7-7","count":3}]}`)
	require.Len(t, packets, 3)
	require.Len(t, packets[0], 18+20)
	require.Equal(t, []byte{0, 0, 0, 1, 8}, packets[0][1:6])
	require.Equal(t, bytes.Repeat([]byte{7}, 20), packets[0][18:])
	// count works for the items of Xray too, in their order
	packets = sent(`{"noise":[{"type":"str","packet":"a","count":"2-2"},{"type":"exp","packet":"<b 0x62>"},{"rand":"5-6","count":2}]}`)
	require.Len(t, packets, 5)
	require.Equal(t, [][]byte{[]byte("a"), []byte("a"), []byte("b")}, packets[:3])
	require.Len(t, packets[3], 5)
	for range 50 {
		require.Contains(t, []int{2, 3, 4}, len(sent(`{"noise":[{"gen":"stun","count":"2-4"}]}`)))
	}
}

func TestH_NoiseReset(t *testing.T) {
	masks, err := Build(parseOptions(t, `{"udp":[{"type":"noise","settings":{"reset":1,"noise":[{"gen":"stun"}]}}]}`))
	require.NoError(t, err)
	raw := &hNoiseConn{}
	conn, err := masks.udp[0].WrapPacketConnClient(t.Context(), raw, nil, nil)
	require.NoError(t, err)
	write := func() {
		_, err = conn.WriteTo([]byte("x"), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443})
		require.NoError(t, err)
	}
	write()
	write()
	require.Len(t, raw.packets, 3)
	time.Sleep(1100 * time.Millisecond)
	write()
	require.Len(t, raw.packets, 5)
	require.NotEqual(t, raw.packets[0], raw.packets[3], "a new one each time")
}

func TestH_NoiseGeneratorErrors(t *testing.T) {
	for settings, want := range map[string]string{
		`{"noise":[{"gen":"other"}]}`:                          `unknown gen "other"`,
		`{"noise":[{"gen":"stun","rand":5}]}`:                  "rand can not follow",
		`{"noise":[{"gen":"quic","type":"str","packet":"a"}]}`: "packet or type",
		`{"noise":[{"rand":5,"count":0}]}`:                     "count must be",
		`{"noise":[{"rand":5,"count":"1-51"}]}`:                "count must be",
	} {
		_, err := Build(parseOptions(t, `{"udp":[{"type":"noise","settings":`+settings+`}]}`))
		require.ErrorContains(t, err, want, settings)
	}
}
