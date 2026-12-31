package finalmask

import (
	"context"
	"errors"
	"net"

	"github.com/sagernet/sing-box/hiddify/webrtcobfs"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// WebRTCMask makes the UDP flow look like a WebRTC call (see hiddify/webrtcobfs). Both ends need it, with the same
// password.
type WebRTCMask struct {
	Password string `json:"password"`
}

func (c *WebRTCMask) BuildUdpmask() (internet.UDPMask, error) {
	if c.Password == "" {
		return nil, errors.New("missing password")
	}
	return webrtcMask{c.Password}, nil
}

type webrtcMask struct{ password string }

func (m webrtcMask) WrapPacketConnClient(_ context.Context, conn net.PacketConn, _ *xnet.Destination, _ *internet.MaskDialer) (net.PacketConn, error) {
	return webrtcobfs.NewClient(conn, m.password), nil
}

func (m webrtcMask) WrapPacketConnServer(_ context.Context, conn net.PacketConn) (net.PacketConn, error) {
	return webrtcobfs.NewServer(conn, m.password), nil
}
