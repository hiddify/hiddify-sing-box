package box_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

// hVayDNSServer runs a server in front of an echo server and returns its address and public key.
func hVayDNSServer(t *testing.T, path string, args ...string) (string, string) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { echo.Close() })
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); _, _ = io.Copy(conn, conn) }()
		}
	}()
	dir := t.TempDir()
	key, pub := filepath.Join(dir, "server.key"), filepath.Join(dir, "server.pub")
	output, err := exec.Command(path, "-gen-key", "-privkey-file", key, "-pubkey-file", pub).CombinedOutput()
	require.NoError(t, err, string(output))
	pubKey, err := os.ReadFile(pub)
	require.NoError(t, err)
	free, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	address := free.LocalAddr().String()
	free.Close()
	command := exec.Command(path, append([]string{"-udp", address, "-privkey-file", key, "-domain", "t.example.com", "-upstream", echo.Addr().String()}, args...)...)
	require.NoError(t, command.Start())
	t.Cleanup(func() { _ = command.Process.Kill(); _ = command.Wait() })
	time.Sleep(300 * time.Millisecond)
	return address, strings.TrimSpace(string(pubKey))
}

// HIDDIFY_VAYDNS_SERVER=path[:path...] of vaydns-server: each must carry traffic with each record
// type, through the resolver tests of the outbound, with the pool and without it.
func TestH_DnsttServerInterop(t *testing.T) {
	paths := os.Getenv("HIDDIFY_VAYDNS_SERVER")
	if paths == "" {
		t.Skip("HIDDIFY_VAYDNS_SERVER is not set")
	}
	type testCase struct {
		name   string
		record string
		args   []string
		extra  string
	}
	var cases []testCase
	for _, record := range []string{"txt", "null", "cname", "mx", "ns", "srv", "caa", "a", "aaaa", "private", "https", "ptr"} {
		cases = append(cases, testCase{name: record, record: record, args: []string{"-record-type", record}})
		cases = append(cases, testCase{name: record + " on a server for all", record: record})
	}
	cases = append(cases,
		testCase{name: "client IDs of 4 only", record: "cname", args: []string{"-clientid-size", "4"}},
		testCase{name: "client IDs of 2 only", record: "txt", args: []string{"-clientid-size", "2"}},
		testCase{name: "dnstt-compat", record: "txt", args: []string{"-dnstt-compat"}, extra: `, "dnstt-compat": true`},
		testCase{name: "short names", record: "cname", args: []string{"-record-type", "cname"}, extra: `, "max-qname-len": 80`},
	)
	for _, path := range filepath.SplitList(paths) {
		old := strings.Contains(filepath.Base(path), "old") || strings.HasSuffix(path, "028") // before 0.3.0
		for _, tc := range cases {
			if old && (strings.Contains(tc.name, "for all") && tc.record != "txt" || strings.Contains(" private https ptr a aaaa ", " "+tc.record+" ") || tc.name == "client IDs of 4 only") {
				continue
			}
			for _, pooled := range []bool{true, false} {
				name := filepath.Base(path) + "/" + tc.name
				if !pooled {
					name += ", no pool"
				}
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					address, pubKey := hVayDNSServer(t, path, tc.args...)
					ctx, cancel := context.WithTimeout(include.Context(context.Background()), 60*time.Second)
					defer cancel()
					instance, err := box.New(box.Options{Context: ctx, Options: hParseOptions(t, ctx, fmt.Sprintf(`{"log": {"disabled": true}, "outbounds": [{"type": "dnstt", "tag": "tunnel", "domain": "t.example.com",
						"pubkey": "%s", "record-type": "%s", "resolvers": ["%s"], "smart_pool": %t%s}]}`, pubKey, tc.record, address, pooled, tc.extra))})
					require.NoError(t, err)
					defer instance.Close()
					start := time.Now()
					require.NoError(t, instance.Start())
					outbound, _ := instance.Outbound().Outbound("tunnel")
					conn, err := outbound.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:80"))
					require.NoError(t, err)
					defer conn.Close()
					opened := time.Since(start)
					sent := make([]byte, 64<<10)
					if tc.extra != "" {
						sent = sent[:16<<10]
					}
					_, _ = rand.Read(sent)
					go conn.Write(sent)
					_ = conn.SetReadDeadline(time.Now().Add(50 * time.Second))
					received := make([]byte, len(sent))
					_, err = io.ReadFull(conn, received)
					require.NoError(t, err)
					require.True(t, bytes.Equal(sent, received))
					t.Logf("open %v, %d KB there and back %v", opened.Round(time.Millisecond), len(sent)>>10, time.Since(start).Round(time.Millisecond))
				})
			}
		}
	}
}

// A connection goes on after the resolver was silent for 40 seconds, with the pool and without it.
// The servers of HIDDIFY_VAYDNS_SERVER have to be v0.4.1 or later for it; older ones are left out.
func TestH_DnsttSurvivesOutage(t *testing.T) {
	paths := os.Getenv("HIDDIFY_VAYDNS_SERVER")
	if paths == "" {
		t.Skip("HIDDIFY_VAYDNS_SERVER is not set")
	}
	for _, path := range filepath.SplitList(paths) {
		if help, _ := exec.Command(path, "-h").CombinedOutput(); !bytes.Contains(help, []byte("-max-silent-memory")) {
			continue
		}
		for _, pooled := range []bool{true, false} {
			t.Run(fmt.Sprint(filepath.Base(path), ", pool ", pooled), func(t *testing.T) {
				t.Parallel()
				server, pubKey := hVayDNSServer(t, path)
				var silent atomic.Bool
				resolver := hDNSRelay(t, server, &silent)
				ctx, cancel := context.WithTimeout(include.Context(context.Background()), 3*time.Minute)
				defer cancel()
				instance, err := box.New(box.Options{Context: ctx, Options: hParseOptions(t, ctx, fmt.Sprintf(`{"log": {"disabled": true}, "outbounds": [{"type": "dnstt", "tag": "tunnel", "domain": "t.example.com",
					"pubkey": "%s", "resolvers": ["%s"], "smart_pool": %t}]}`, pubKey, resolver, pooled))})
				require.NoError(t, err)
				defer instance.Close()
				require.NoError(t, instance.Start())
				outbound, _ := instance.Outbound().Outbound("tunnel")
				conn, err := outbound.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:80"))
				require.NoError(t, err)
				defer conn.Close()
				echo := func(text string) {
					_, err := conn.Write([]byte(text))
					require.NoError(t, err)
					_ = conn.SetReadDeadline(time.Now().Add(time.Minute))
					received := make([]byte, len(text))
					_, err = io.ReadFull(conn, received)
					require.NoError(t, err)
					require.Equal(t, text, string(received))
				}
				echo("before")
				silent.Store(true)
				time.Sleep(40 * time.Second)
				silent.Store(false)
				start := time.Now()
				echo("after")
				t.Log("went on after ", time.Since(start).Round(time.Millisecond))
			})
		}
	}
}

// hDNSRelay passes DNS messages on to server and back, and drops all of them while silent is set.
func hDNSRelay(t *testing.T, server string, silent *atomic.Bool) string {
	relay, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { relay.Close() })
	go func() {
		upstreams := make(map[string]net.Conn)
		defer func() {
			for _, upstream := range upstreams {
				upstream.Close()
			}
		}()
		buffer := make([]byte, 4096)
		for {
			n, client, err := relay.ReadFrom(buffer)
			if err != nil {
				return
			}
			if silent.Load() {
				continue
			}
			upstream := upstreams[client.String()]
			if upstream == nil {
				if upstream, err = net.Dial("udp", server); err != nil {
					return
				}
				upstreams[client.String()] = upstream
				go func() {
					answer := make([]byte, 4096)
					for {
						n, err := upstream.Read(answer)
						if err != nil {
							return
						}
						if !silent.Load() {
							_, _ = relay.WriteTo(answer[:n], client)
						}
					}
				}()
			}
			_, _ = upstream.Write(buffer[:n])
		}
	}()
	return relay.LocalAddr().String()
}
