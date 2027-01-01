package listener

import (
	"net"

	"github.com/sagernet/sing-box/hiddify/mendlink"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

// With mend, an inbound over TCP takes connections over UDP of the same port as well, and one over UDP has its packets
// mended (see hiddify/mendlink). One that uses both has one socket for both.

func (l *Listener) hMendUDP(conn net.PacketConn) (net.PacketConn, error) {
	if !l.listenOptions.Mend.IsEnabled() {
		return conn, nil
	}
	if l.listenOptions.Mend.Password == "" {
		conn.Close()
		return nil, E.New("mend: missing password")
	}
	server, err := mendlink.NewServer(conn, l.listenOptions.Mend.Password)
	if err != nil {
		conn.Close()
		return nil, err
	}
	l.hMend, l.hPackets = server, server.Packets()
	return l.hPackets, nil
}

func (l *Listener) hMendTCP(listener net.Listener) (net.Listener, error) {
	if !l.listenOptions.Mend.IsEnabled() {
		return listener, nil
	}
	if l.hMend == nil {
		if _, err := l.ListenUDP(); err != nil {
			listener.Close()
			return nil, err
		}
	}
	return l.hMend.Listener(listener), nil
}

// hLoopUDPIn is loopUDPIn for packets that do not come right from the socket.
func (l *Listener) hLoopUDPIn() {
	for {
		buffer := buf.NewPacket()
		n, from, err := l.hPackets.ReadFrom(buffer.FreeBytes())
		if err != nil {
			buffer.Release()
			if !l.shutdown.Load() || !E.IsClosed(err) {
				l.logger.Error("udp listener closed: ", err)
			}
			l.udpConn.Close()
			return
		}
		buffer.Truncate(n)
		if l.hRefuses(M.SocksaddrFromNet(from).Addr) {
			buffer.Release()
			continue
		}
		if !l.threadUnsafePacketWriter {
			buffer.IncRef()
		}
		l.packetHandler.NewPacket(buffer, M.SocksaddrFromNet(from).Unwrap())
		if !l.threadUnsafePacketWriter {
			buffer.DecRef()
			buffer.Release()
		}
	}
}
