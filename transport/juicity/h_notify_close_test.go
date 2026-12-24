package juicity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	stdTLS "crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing/common/bufio"

	"github.com/stretchr/testify/require"
)

// A client that has sent its request and says so (a FIN, as other Juicity clients do) still gets
// the answer: the relay used to close the stream when its reading side ended.
func TestH_JuicityAnswerAfterHalfClose(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	listener, err := quic.ListenAddr("127.0.0.1:0", &stdTLS.Config{
		Certificates: []stdTLS.Certificate{{Certificate: [][]byte{certificate}, PrivateKey: key}},
		NextProtos:   []string{ALPN},
	}, nil)
	require.NoError(t, err)
	defer listener.Close()

	destination, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer destination.Close()
	go func() {
		conn, err := destination.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		request, _ := io.ReadAll(conn)
		time.Sleep(200 * time.Millisecond)
		_, _ = conn.Write(append([]byte("answer to "), request...))
	}()

	client, err := quic.DialAddr(t.Context(), listener.Addr().String(), &stdTLS.Config{InsecureSkipVerify: true, NextProtos: []string{ALPN}}, nil)
	require.NoError(t, err)
	defer client.CloseWithError(0, "")
	stream, err := client.OpenStreamSync(t.Context())
	require.NoError(t, err)
	_, err = stream.Write([]byte("request"))
	require.NoError(t, err)
	require.NoError(t, stream.Close())

	server, err := listener.Accept(t.Context())
	require.NoError(t, err)
	accepted, err := server.AcceptStream(t.Context())
	require.NoError(t, err)
	remote, err := net.Dial("tcp", destination.Addr().String())
	require.NoError(t, err)
	go bufio.CopyConn(t.Context(), &serverConn{Stream: accepted}, remote)

	_ = stream.SetReadDeadline(time.Now().Add(5 * time.Second))
	answer, err := io.ReadAll(stream)
	require.NoError(t, err)
	require.Equal(t, "answer to request", string(answer))
}
