package masque

import (
	"sync"

	"github.com/sagernet/wireguard-go/tun"
	"github.com/songgao/water"
)

type NetstackAdapter struct {
	dev      tun.Device
	slabPool sync.Pool // *[]byte: the slab a device read fills, with tun.ReadPacketSpacing around the packet
}

func (n *NetstackAdapter) ReadPacket(buf []byte) (int, error) {
	slabPtr := n.slabPool.Get().(*[]byte)
	defer n.slabPool.Put(slabPtr)
	if size := len(buf) + 2*tun.ReadPacketSpacing; len(*slabPtr) < size {
		*slabPtr = make([]byte, size)
	}
	var packets [1]tun.ReadPacket
	count, err := n.dev.Read(*slabPtr, packets[:])
	if count == 0 {
		return 0, err
	}
	packet := packets[0]
	return copy(buf, (*slabPtr)[packet.Offset:packet.Offset+packet.Size]), nil
}

func (n *NetstackAdapter) WritePacket(pkt []byte) error {
	// Write expects a slice of packet buffers.
	_, err := n.dev.Write([][]byte{pkt}, 0)
	return err
}

// NewNetstackAdapter creates a new NetstackAdapter.
func NewNetstackAdapter(dev tun.Device) TunnelDevice {
	return &NetstackAdapter{
		dev: dev,
		slabPool: sync.Pool{
			New: func() any {
				var slab []byte
				return &slab
			},
		},
	}
}

type WaterAdapter struct {
	iface *water.Interface
}

func (w *WaterAdapter) ReadPacket(buf []byte) (int, error) {
	n, err := w.iface.Read(buf)
	if err != nil {
		return 0, err
	}

	return n, nil
}

func (w *WaterAdapter) WritePacket(pkt []byte) error {
	_, err := w.iface.Write(pkt)
	return err
}

func NewWaterAdapter(iface *water.Interface) TunnelDevice {
	return &WaterAdapter{iface: iface}
}
