package finalmask

import (
	"context"
	"math/rand/v2"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/sagernet/sing-box/hiddify/flowstart"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/xtls/xray-core/common/crypto"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/noise"
)

// maxNoiseCount is the most packets of one noise item.
const maxNoiseCount = 50

// noiseGenerators make the packets an item of the noise mask names with "gen", as GFW-knocker's Xray-core does. They
// are new each time. A header takes the item's rand after it; the others are whole packets.
var noiseGenerators = map[string]struct {
	packets func(count int) [][]byte
	header  bool
}{
	"quic":     {packets: eachNew(func() []byte { return flowstart.QUICHeader(flowstart.QUICv2) }), header: true},
	"quicv1":   {packets: eachNew(func() []byte { return flowstart.QUICHeader(flowstart.QUICv1) }), header: true},
	"quicinit": {packets: eachNew(flowstart.QUICv2Packet)},
	"stun":     {packets: eachNew(func() []byte { return flowstart.STUNConnectivityChecks()[0] })},
	"sip":      {packets: eachNew(flowstart.SIPOptions)},
	"rtp":      {packets: func(count int) [][]byte { return flowstart.RTPStream(false, count) }},
	"srtp":     {packets: func(count int) [][]byte { return flowstart.RTPStream(true, count) }},
}

func eachNew(packet func() []byte) func(count int) [][]byte {
	return func(count int) [][]byte {
		packets := make([][]byte, count)
		for i := range packets {
			packets[i] = packet()
		}
		return packets
	}
}

// BuildUdpmask is Xray's noise mask, or noiseMask when an item has a "gen" or "count", which Xray does not know.
func (c *NoiseMask) BuildUdpmask() (internet.UDPMask, error) {
	extended := false
	for i, item := range c.Noise {
		if item.Count != nil {
			extended = true
			if item.Count.From < 1 || item.Count.To > maxNoiseCount {
				return nil, E.New("noise[", i, "]: count must be from 1 to ", maxNoiseCount)
			}
		}
		if item.Gen == "" {
			continue
		}
		extended = true
		generator, known := noiseGenerators[item.Gen]
		switch {
		case !known:
			return nil, E.New("noise[", i, "]: unknown gen ", strconv.Quote(item.Gen))
		case len(item.Packet) > 0 || item.Type != "":
			return nil, E.New("noise[", i, "]: gen can not be used with packet or type")
		case !generator.header && item.Rand.To > 0:
			return nil, E.New("noise[", i, "]: gen ", item.Gen, " is a whole packet, rand can not follow it")
		}
	}
	built, err := c.Build()
	if err != nil {
		return nil, err
	}
	config := built.(*noise.Config)
	if !extended {
		return config, nil
	}
	return &noiseMask{config: config, items: c.Noise}, nil
}

// noiseMask is Xray's noise mask with items that name a generator or have a count.
type noiseMask struct {
	config *noise.Config
	items  []NoiseItem // of the same index as config.Items
}

func (m *noiseMask) WrapPacketConnClient(_ context.Context, conn net.PacketConn, _ *xnet.Destination, _ *internet.MaskDialer) (net.PacketConn, error) {
	return &noiseConn{PacketConn: conn, mask: m, until: map[string]time.Time{}}, nil
}

func (m *noiseMask) WrapPacketConnServer(ctx context.Context, conn net.PacketConn) (net.PacketConn, error) {
	return m.WrapPacketConnClient(ctx, conn, nil, nil)
}

// round is the noise to send once, each packet an item of Xray's.
func (m *noiseMask) round() *noise.Config {
	round := &noise.Config{}
	for i, item := range m.items {
		count := 1
		if item.Count != nil {
			count = int(item.Count.From + rand.Int32N(item.Count.To-item.Count.From+1))
		}
		built := m.config.Items[i]
		if item.Gen == "" {
			for range count {
				round.Items = append(round.Items, built)
			}
			continue
		}
		for _, packet := range noiseGenerators[item.Gen].packets(count) {
			if built.RandMax > 0 {
				payload := make([]byte, crypto.RandBetween(built.RandMin, built.RandMax+1))
				crypto.RandBytesBetween(payload, byte(built.RandRangeMin), byte(built.RandRangeMax))
				packet = append(packet, payload...)
			}
			round.Items = append(round.Items, &noise.Item{Packet: packet, DelayMin: built.DelayMin, DelayMax: built.DelayMax})
		}
	}
	return round
}

// noiseConn sends a round of noise when Xray's noise does: before the first packet to an address, and before one that
// comes after a pause of reset.
type noiseConn struct {
	net.PacketConn
	mask   *noiseMask
	access sync.Mutex
	until  map[string]time.Time // no noise to the address before that
}

func (c *noiseConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.access.Lock()
	defer c.access.Unlock()
	config, key := c.mask.config, addr.String()
	until, sent := c.until[key]
	conn := c.PacketConn
	if !sent || config.ResetMax > 0 && time.Now().After(until) {
		// a new connection of Xray's noise sends all of it before the packet
		fresh, err := noise.NewConnClient(c.mask.round(), conn)
		if err != nil {
			return 0, err
		}
		conn = fresh
	}
	n, err := conn.WriteTo(p, addr)
	c.until[key] = time.Now().Add(time.Duration(crypto.RandBetween(config.ResetMin, config.ResetMax)) * time.Second)
	return n, err
}
