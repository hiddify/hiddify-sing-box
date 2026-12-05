//go:build with_quic

package box_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"github.com/stretchr/testify/require"
)

// Interop tests against the reference Juicity programs of github.com/juicity/juicity
// (`go build ./cmd/server`, `go build ./cmd/client`). HIDDIFY_JUICITY_SERVER and
// HIDDIFY_JUICITY_CLIENT are the paths of juicity-server and juicity-client; a test skips when
// its program is not set.
func hJuicityBinary(t *testing.T, variable string) string {
	t.Helper()
	value := os.Getenv(variable)
	if value == "" {
		t.Skip(variable + " is not set")
	}
	return value
}

// hStartJuicityBinary runs a reference program with config until the test ends. With a TCP port
// it waits for the port to accept, otherwise a moment.
func hStartJuicityBinary(t *testing.T, binary string, config string, tcpPort int) {
	t.Helper()
	directory := t.TempDir()
	configPath := filepath.Join(directory, "config.json")
	require.NoError(t, os.WriteFile(configPath, []byte(config), 0o600))
	command := exec.Command(binary, "run", "-c", configPath, "--log-disable-color", "--log-file", filepath.Join(directory, "juicity.log"))
	var output bytes.Buffer
	command.Stdout = &output
	command.Stderr = &output
	require.NoError(t, command.Start())
	exited := make(chan struct{})
	go func() {
		command.Wait()
		close(exited)
	}()
	t.Cleanup(func() {
		command.Process.Kill()
		<-exited
		if t.Failed() {
			t.Log(filepath.Base(binary) + " output:\n" + output.String())
		}
	})
	if tcpPort == 0 {
		select {
		case <-exited:
			require.FailNow(t, filepath.Base(binary)+" exited", output.String())
		case <-time.After(time.Second):
		}
		return
	}
	require.Eventually(t, func() bool {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(tcpPort), 100*time.Millisecond)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	}, 10*time.Second, 50*time.Millisecond, filepath.Base(binary)+" did not start")
}

// hJuicityChain writes a leaf certificate signed by its own CA as fullchain.pem (leaf, then CA)
// and key.pem, and returns their paths and the full chain.
func hJuicityChain(t *testing.T) (chainPath, keyPath, chainPEM string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Hiddify test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caTemplate, &leafKey.PublicKey, caKey)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	require.NoError(t, err)
	chainPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	directory := t.TempDir()
	chainPath = filepath.Join(directory, "fullchain.pem")
	keyPath = filepath.Join(directory, "key.pem")
	require.NoError(t, os.WriteFile(chainPath, []byte(chainPEM), 0o600))
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600))
	return
}

// The Juicity outbound against the reference juicity-server: TCP, a server that speaks first,
// UDP to two destinations on one session, more streams than the server's limit of 100, and the
// chain hash that the server's own generate-certchain-hash prints for a two-certificate chain.
func TestH_JuicityInteropServer(t *testing.T) {
	binary := hJuicityBinary(t, "HIDDIFY_JUICITY_SERVER")
	echoAddress := hStartEcho(t)
	chainPath, keyPath, _ := hJuicityChain(t)
	hashOutput, err := exec.Command(binary, "generate-certchain-hash", chainPath).Output()
	require.NoError(t, err)
	chainHash := strings.TrimSpace(string(hashOutput))
	require.Len(t, chainHash, 44, "generate-certchain-hash: %s", chainHash)
	for _, variant := range []struct{ name, serverCongestion, outbound string }{
		{"pinned bbr", "bbr", `, "pinned_certchain_sha256": "` + chainHash + `"`},
		{"pinned sni cubic", "cubic", `, "congestion_control": "cubic", "pinned_certchain_sha256": "` + chainHash + `", "tls": {"server_name": "example.com"}`},
		{"insecure new_reno", "new_reno", `, "congestion_control": "new_reno", "tls": {"enabled": true, "server_name": "example.com", "insecure": true}`},
	} {
		t.Run(variant.name, func(t *testing.T) {
			serverPort := hJuicityFreePort(t)
			mixedPort := hFreeTCPPort(t)
			hStartJuicityBinary(t, binary, `{
				"listen": "127.0.0.1:`+strconv.Itoa(serverPort)+`",
				"users": {"`+hInteropUUID+`": "`+hJuicityPassword+`"},
				"certificate": `+hJuicityJSON(chainPath)+`,
				"private_key": `+hJuicityJSON(keyPath)+`,
				"congestion_control": "`+variant.serverCongestion+`",
				"log_level": "debug"
			}`, 0)
			hStartInteropBox(t, `{
				"log": {"disabled": true},
				"inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(mixedPort)+`}],
				"outbounds": [{"type": "juicity", "tag": "juicity", "server": "127.0.0.1", "server_port": `+strconv.Itoa(serverPort)+`,
					"uuid": "`+hInteropUUID+`", "password": "`+hJuicityPassword+`"`+variant.outbound+`}]
			}`, nil)
			hEchoThroughSOCKS(t, mixedPort, echoAddress)
			hUDPEchoThroughSOCKS(t, mixedPort, hStartUDPEcho(t), hStartUDPEcho(t))
			hJuicityGreeting(t, mixedPort)
			hJuicityManyStreams(t, mixedPort, echoAddress, 130)
			hEchoThroughSOCKS(t, mixedPort, echoAddress)
		})
	}
	t.Run("wrong pin", func(t *testing.T) {
		serverPort := hJuicityFreePort(t)
		mixedPort := hFreeTCPPort(t)
		otherPEM, _ := hSelfSignedPEM(t)
		hStartJuicityBinary(t, binary, `{
			"listen": "127.0.0.1:`+strconv.Itoa(serverPort)+`",
			"users": {"`+hInteropUUID+`": "`+hJuicityPassword+`"},
			"certificate": `+hJuicityJSON(chainPath)+`,
			"private_key": `+hJuicityJSON(keyPath)+`,
			"congestion_control": "bbr"
		}`, 0)
		hStartInteropBox(t, `{
			"log": {"disabled": true},
			"inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(mixedPort)+`}],
			"outbounds": [{"type": "juicity", "tag": "juicity", "server": "127.0.0.1", "server_port": `+strconv.Itoa(serverPort)+`,
				"uuid": "`+hInteropUUID+`", "password": "`+hJuicityPassword+`", "pinned_certchain_sha256": "`+hJuicityCertHash(t, otherPEM)+`"}]
		}`, nil)
		require.Error(t, hJuicityDialEcho(mixedPort, echoAddress))
	})
}

// hJuicityGreeting reads the greeting of a server that speaks first, without sending anything.
func hJuicityGreeting(t *testing.T, proxyPort int) {
	t.Helper()
	greeter, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer greeter.Close()
	go func() {
		for {
			conn, err := greeter.Accept()
			if err != nil {
				return
			}
			conn.Write([]byte("220 hiddify\r\n"))
			conn.Close()
		}
	}()
	client := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", uint16(proxyPort)), socks.Version5, "", "")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(greeter.Addr().String()))
	require.NoError(t, err)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	greeting := make([]byte, len("220 hiddify\r\n"))
	_, err = io.ReadFull(conn, greeting)
	require.NoError(t, err)
	require.Equal(t, "220 hiddify\r\n", string(greeting))
}

// hJuicityManyStreams holds count echo connections open at once through the SOCKS proxy.
func hJuicityManyStreams(t *testing.T, proxyPort int, echoAddress string, count int) {
	t.Helper()
	client := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", uint16(proxyPort)), socks.Version5, "", "")
	conns := make([]net.Conn, count)
	errs := make([]error, count)
	var group sync.WaitGroup
	for i := range conns {
		group.Add(1)
		go func() {
			defer group.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			conn, err := client.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(echoAddress))
			if err != nil {
				errs[i] = err
				return
			}
			conns[i] = conn
			conn.SetDeadline(time.Now().Add(15 * time.Second))
			payload := []byte("stream " + strconv.Itoa(i))
			if _, err = conn.Write(payload); err != nil {
				errs[i] = err
				return
			}
			reply := make([]byte, len(payload))
			if _, err = io.ReadFull(conn, reply); err != nil {
				errs[i] = err
			} else if !bytes.Equal(payload, reply) {
				errs[i] = io.ErrUnexpectedEOF
			}
		}()
	}
	group.Wait()
	for i, conn := range conns {
		if conn != nil {
			conn.Close()
		}
		require.NoError(t, errs[i], "connection %d of %d", i, count)
	}
}

// The reference juicity-client against the Juicity inbound: TCP and UDP through the client's
// SOCKS5 port, with the chain hash pinned and with allow_insecure.
func TestH_JuicityInteropClient(t *testing.T) {
	binary := hJuicityBinary(t, "HIDDIFY_JUICITY_CLIENT")
	echoAddress := hStartEcho(t)
	certPEM, keyPEM := hSelfSignedPEM(t)
	for _, variant := range []struct{ name, inbound, client string }{
		{"pinned bbr", ``, `"congestion_control": "bbr", "pinned_certchain_sha256": "` + hJuicityCertHash(t, certPEM) + `"`},
		{"insecure cubic", `, "congestion_control": "cubic"`, `"congestion_control": "cubic", "allow_insecure": true`},
	} {
		t.Run(variant.name, func(t *testing.T) {
			serverPort := hJuicityFreePort(t)
			clientPort := hFreeTCPPort(t)
			hStartInteropBox(t, `{
				"log": {"disabled": true},
				"inbounds": [{"type": "juicity", "tag": "juicity-in", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(serverPort)+`,
					"users": [{"name": "hiddify", "uuid": "`+hInteropUUID+`", "password": "`+hJuicityPassword+`"}],
					"tls": {"enabled": true, "certificate": [`+hJuicityJSON(certPEM)+`], "key": [`+hJuicityJSON(keyPEM)+`]}`+variant.inbound+`}],
				"outbounds": [{"type": "direct", "tag": "direct"}]
			}`, nil)
			hStartJuicityBinary(t, binary, `{
				"listen": "127.0.0.1:`+strconv.Itoa(clientPort)+`",
				"server": "127.0.0.1:`+strconv.Itoa(serverPort)+`",
				"uuid": "`+hInteropUUID+`",
				"password": "`+hJuicityPassword+`",
				"sni": "example.com",
				`+variant.client+`,
				"log_level": "debug"
			}`, clientPort)
			hEchoThroughSOCKS(t, clientPort, echoAddress)
			hUDPEchoThroughSOCKS(t, clientPort, hStartUDPEcho(t), hStartUDPEcho(t))
			hJuicityGreeting(t, clientPort)
			hJuicityManyStreams(t, clientPort, echoAddress, 40)
		})
	}
}

// Underlay against the reference juicity-server: UDP to two destinations as datagrams beside the
// QUIC connection. The reference server forwards the opening datagram undecrypted, as 48 bytes of
// noise, which the echo here does not answer.
func TestH_JuicityInteropServerUnderlay(t *testing.T) {
	binary := hJuicityBinary(t, "HIDDIFY_JUICITY_SERVER")
	chainPath, keyPath, _ := hJuicityChain(t)
	hashOutput, err := exec.Command(binary, "generate-certchain-hash", chainPath).Output()
	require.NoError(t, err)
	serverPort := hJuicityFreePort(t)
	relayPort, toServer, fromServer := hJuicityUDPRelay(t, "127.0.0.1:"+strconv.Itoa(serverPort))
	mixedPort := hFreeTCPPort(t)
	hStartJuicityBinary(t, binary, `{
		"listen": "127.0.0.1:`+strconv.Itoa(serverPort)+`",
		"users": {"`+hInteropUUID+`": "`+hJuicityPassword+`"},
		"certificate": `+hJuicityJSON(chainPath)+`,
		"private_key": `+hJuicityJSON(keyPath)+`,
		"congestion_control": "bbr",
		"log_level": "debug"
	}`, 0)
	hStartInteropBox(t, `{
		"log": {"disabled": true},
		"inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(mixedPort)+`}],
		"outbounds": [{"type": "juicity", "tag": "juicity", "server": "127.0.0.1", "server_port": `+strconv.Itoa(relayPort)+`,
			"uuid": "`+hInteropUUID+`", "password": "`+hJuicityPassword+`", "underlay": true,
			"pinned_certchain_sha256": "`+strings.TrimSpace(string(hashOutput))+`"}]
	}`, nil)
	hEchoThroughSOCKS(t, mixedPort, hStartEcho(t))
	hUDPEchoThroughSOCKS(t, mixedPort, hStartUDPEchoSkippingNoise(t), hStartUDPEchoSkippingNoise(t))
	require.Equal(t, int64(10), toServer.Load())
	require.Equal(t, int64(8), fromServer.Load())
}
