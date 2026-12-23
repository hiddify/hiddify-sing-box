//go:build with_utls

package tls

import (
	"context"
	stdtls "crypto/tls"
	"io"
	"net"
	"net/http/httptest"
	"testing"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"

	utls "github.com/metacubex/utls"
	"github.com/stretchr/testify/require"
)

// "random" is drawn from these when the process starts; Xray takes only those with X25519MLKEM768.
func TestH_RandomFingerprintsArePostQuantum(t *testing.T) {
	for _, id := range []utls.ClientHelloID{hChromeFingerprint, utls.HelloFirefox_Auto, utls.HelloSafari_Auto} {
		spec, err := utls.UTLSIdToSpec(id)
		require.NoError(t, err)
		var found bool
		for _, extension := range spec.Extensions {
			if keyShare, isKeyShare := extension.(*utls.KeyShareExtension); isKeyShare {
				for _, share := range keyShare.KeyShares {
					found = found || share.Group == utls.X25519MLKEM768
				}
			}
		}
		require.True(t, found, id.Str())
	}
}

type hCountConn struct {
	net.Conn
	written int
}

func (c *hCountConn) Write(b []byte) (int, error) {
	c.written += len(b)
	return c.Conn.Write(b)
}

// As a browser: full records from the first write on, and no close_notify at the end.
func TestH_UTLSRecordsAndClose(t *testing.T) {
	server := httptest.NewUnstartedServer(nil)
	server.StartTLS()
	certificate := server.TLS.Certificates[0]
	server.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	go func() {
		conn, aErr := listener.Accept()
		if aErr != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(io.Discard, stdtls.Server(conn, &stdtls.Config{Certificates: []stdtls.Certificate{certificate}}))
	}()
	config, err := NewUTLSClient(context.Background(), logger.NOP(), "example.com", option.OutboundTLSOptions{
		Enabled: true, ServerName: "example.com", Insecure: true, UTLS: &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"},
	})
	require.NoError(t, err)
	raw, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	counter := &hCountConn{Conn: raw}
	conn, err := ClientHandshake(context.Background(), counter, config)
	require.NoError(t, err)
	before := counter.written
	_, err = conn.Write(make([]byte, 16384))
	require.NoError(t, err)
	require.Equal(t, 16384+5+1+16, counter.written-before, "one full record")
	before = counter.written
	require.NoError(t, conn.Close())
	require.Equal(t, before, counter.written, "nothing is sent on close")
}
