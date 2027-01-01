//go:build with_quic

package box_test

import (
	"context"
	"crypto/tls"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/quic-go"

	"github.com/stretchr/testify/require"
)

// Xray's client from v26.5.3 to v26.7.28 drops what it sends when we announce that we take larger datagrams than its
// buffer: UDP packets above some 1,300 bytes never came.
func TestH_Hysteria2AnnouncesItsDatagrams(t *testing.T) {
	serverTLS, _, _, _ := hHysteria2Certificate(t)
	port := hHysteria2ObfsServer(t, serverTLS, `"up_mbps": 100`)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, "127.0.0.1:"+strconv.Itoa(port), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, &quic.Config{EnableDatagrams: true, InitialPacketSize: 1400})
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	var tooLarge *quic.DatagramTooLargeError
	require.ErrorAs(t, conn.SendDatagram(make([]byte, 1300)), &tooLarge)
	require.LessOrEqual(t, tooLarge.MaxDatagramPayloadSize, int64(1200))
	require.Greater(t, tooLarge.MaxDatagramPayloadSize, int64(1150))
}
