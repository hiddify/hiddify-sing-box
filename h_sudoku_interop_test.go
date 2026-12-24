//go:build with_sudoku

package box_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"
)

// Tests of this build's Sudoku against older ones, each an own process:
//   - HIDDIFY_SUDOKU_OLD: sing-box binaries of older Hiddify versions, separated by ":"
//   - HIDDIFY_SUDOKU_REF: binaries of SUDOKU-ASCII/sudoku releases from v0.5.0 on, separated by ":"
//   - HIDDIFY_SUDOKU_REF_V04: the same for v0.4.x, whose stream and poll masks are another protocol

type hSudokuCase struct {
	name string
	// options that are the same on both sides, in the names of sing-box
	shared map[string]any
	mask   string // off, legacy, stream, poll, ws or auto
	mux    string
	// the client's mode when the server is in auto
	clientMask string
}

func hSudokuCases() []hSudokuCase {
	var cases []hSudokuCase
	add := func(name, mask, mux string, shared map[string]any) {
		cases = append(cases, hSudokuCase{name: name, shared: shared, mask: mask, mux: mux})
	}
	for _, pure := range []bool{true, false} {
		downlink := map[bool]string{true: "pure", false: "packed"}[pure]
		for name, table := range map[string]map[string]any{
			"entropy":    {"table_type": "prefer_entropy"},
			"ascii":      {"table_type": "prefer_ascii"},
			"up-ascii":   {"table_type": "up_ascii_down_entropy"},
			"down-ascii": {"table_type": "up_entropy_down_ascii"},
			"custom":     {"table_type": "prefer_entropy", "custom_table": "xpxvvpvv"},
			"rotate":     {"table_type": "prefer_entropy", "custom_tables": []string{"xpxvvpvv", "vxpvxvvp", "pvvxxpvv"}},
			"up-ascii-rotate": {
				"table_type": "up_ascii_down_entropy", "custom_tables": []string{"xpxvvpvv", "vxpvxvvp"},
			},
			"aes":          {"aead_method": "aes-128-gcm"},
			"no-aead":      {"aead_method": "none"},
			"no-padding":   {"padding_min": 0, "padding_max": 0},
			"full-padding": {"padding_min": 100, "padding_max": 100},
		} {
			table["enable_pure_downlink"] = pure
			add("table/"+name+"/"+downlink, "off", "off", table)
		}
		for _, mask := range []string{"off", "legacy", "stream", "poll", "ws", "auto"} {
			for _, mux := range []string{"off", "auto", "on"} {
				add("mask/"+mask+"/mux-"+mux+"/"+downlink, mask, mux, map[string]any{"enable_pure_downlink": pure})
			}
		}
	}
	for _, mask := range []string{"stream", "poll", "ws"} { // each client mode at an auto server
		cases = append(cases, hSudokuCase{name: "mask/auto-from-" + mask, mask: "auto", clientMask: mask, mux: "on", shared: map[string]any{"path_root": "aabbcc"}})
	}
	return cases
}

func hJSON(t *testing.T, v any) string {
	content, err := json.Marshal(v)
	require.NoError(t, err)
	return string(content)
}

func hMerge(maps ...map[string]any) map[string]any {
	result := make(map[string]any)
	for _, m := range maps {
		for k, v := range m {
			result[k] = v
		}
	}
	return result
}

// configs of a server and of a client with a mixed inbound, for sing-box
func (c hSudokuCase) boxServer(t *testing.T, port int) string {
	inbound := hMerge(c.shared, map[string]any{
		"type": "sudoku", "listen": "127.0.0.1", "listen_port": port, "key": "hiddify-test-key", "disable_http_mask": c.mask == "off",
	})
	if c.mask != "off" {
		inbound["http_mask_mode"] = c.mask
	}
	return hJSON(t, map[string]any{
		"log": map[string]any{"level": "warn"}, "inbounds": []any{inbound}, "outbounds": []any{map[string]any{"type": "direct"}},
	})
}

func (c hSudokuCase) boxClient(t *testing.T, port, proxyPort int) string {
	outbound := hMerge(c.shared, map[string]any{
		"type": "sudoku", "server": "127.0.0.1", "server_port": port, "key": "hiddify-test-key", "multiplex": c.mux,
	})
	mask := map[string]any{"enabled": c.mask != "off"}
	if c.mask != "off" {
		mask["mode"] = c.mask
		if c.clientMask != "" {
			mask["mode"] = c.clientMask
		}
	}
	if root, loaded := outbound["path_root"]; loaded {
		mask["path_root"] = root
		delete(outbound, "path_root")
	}
	outbound["http_mask"] = mask
	return hJSON(t, map[string]any{
		"log":       map[string]any{"level": "warn"},
		"inbounds":  []any{map[string]any{"type": "mixed", "listen": "127.0.0.1", "listen_port": proxyPort}},
		"outbounds": []any{outbound},
	})
}

// reference is the config of the original Sudoku, whose padding defaults differ from ours, which is no matter to the peer.
func (c hSudokuCase) reference(t *testing.T, mode string, port, proxyPort int) string {
	mask := map[string]any{"disable": c.mask == "off", "mode": c.mask, "path_root": c.shared["path_root"]}
	if c.mask == "off" {
		mask["mode"] = "legacy"
	}
	config := map[string]any{
		"mode": mode, "transport": "tcp", "key": "hiddify-test-key", "aead": "chacha20-poly1305", "ascii": "prefer_entropy",
		"padding_min": 10, "padding_max": 30, "enable_pure_downlink": true, "multiplex": c.mux, "httpmask": mask,
		"suspicious_action": "silent",
	}
	for from, to := range map[string]string{
		"table_type": "ascii", "aead_method": "aead", "custom_table": "custom_table", "custom_tables": "custom_tables",
		"padding_min": "padding_min", "padding_max": "padding_max", "enable_pure_downlink": "enable_pure_downlink",
	} {
		if value, loaded := c.shared[from]; loaded {
			config[to] = value
		}
	}
	if mode == "server" {
		config["local_port"] = port
	} else {
		config["local_port"] = proxyPort
		config["server_address"] = "127.0.0.1:" + strconv.Itoa(port)
		config["rule_urls"] = []string{"global"}
		if c.clientMask != "" {
			mask["mode"] = c.clientMask
		}
	}
	return hJSON(t, config)
}

// hStartPeer runs an older binary until the test ends and waits for its port. The output shows when the test fails.
func hStartPeer(t *testing.T, config string, port int, binary string, arguments ...string) {
	t.Helper()
	directory := t.TempDir()
	path := filepath.Join(directory, "config.json")
	require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
	command := exec.Command(binary, append(arguments, "-c", path)...)
	command.Dir = directory
	var output bytes.Buffer
	command.Stdout, command.Stderr = &output, &output
	require.NoError(t, command.Start())
	t.Cleanup(func() {
		command.Process.Kill()
		command.Wait()
		if t.Failed() {
			t.Log(config + "\n" + output.String())
		}
	})
	require.Eventually(t, func() bool {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 100*time.Millisecond)
		if err == nil {
			conn.Close()
		}
		return err == nil
	}, 20*time.Second, 50*time.Millisecond, "the peer did not start")
}

// hStartReverser answers what it read until the end of the request, so it needs a half-closed connection.
func hStartReverser(t *testing.T) string {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				request, _ := io.ReadAll(conn)
				conn.Write(append([]byte("got:"), request...))
			}()
		}
	}()
	return listener.Addr().String()
}

// hSudokuLoad moves data through a proxy the way applications do: several connections at once with
// writes of all sizes, a request that ends with a half close, and datagrams.
func hSudokuLoad(t *testing.T, proxyPort int, size int, halfClose bool) {
	t.Helper()
	echo, reverser := hStartEcho(t), hStartReverser(t)
	client := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", uint16(proxyPort)), socks.Version5, "", "")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var group errgroup.Group
	for i := range 4 {
		group.Go(func() error {
			conn, err := client.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(echo))
			if err != nil {
				return err
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(60 * time.Second))
			random := rand.New(rand.NewSource(int64(i)))
			payload, received := make([]byte, size), make([]byte, size)
			random.Read(payload)
			go func() {
				for rest := payload; len(rest) > 0; {
					n := min(len(rest), 1+random.Intn(1<<random.Intn(18)))
					if _, err := conn.Write(rest[:n]); err != nil {
						return
					}
					rest = rest[n:]
				}
			}()
			if _, err = io.ReadFull(conn, received); err != nil {
				return err
			}
			if !bytes.Equal(payload, received) {
				return errors.New("the echo differs")
			}
			return nil
		})
	}
	group.Go(func() error {
		if !halfClose {
			return nil
		}
		conn, err := client.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(reverser))
		if err != nil {
			return err
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(30 * time.Second))
		if _, err = conn.Write([]byte("half close")); err != nil {
			return err
		}
		if err = conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
			return err
		}
		answer, err := io.ReadAll(conn)
		if err != nil || string(answer) != "got:half close" {
			return errors.New("half close: " + string(answer))
		}
		return nil
	})
	require.NoError(t, group.Wait())
	hShadowQUICUDPEcho(t, proxyPort, []int{1, 100, 1200, 8000}, hStartUDPEcho(t))
}

func hPeerBinaries(name string) []string {
	if value := os.Getenv(name); value != "" {
		return strings.Split(value, ":")
	}
	return nil
}

// Every mode, in both directions, with a peer of an older version and the same configs as always.
func TestH_SudokuOldVersions(t *testing.T) {
	type peer struct {
		name, binary string
		start        func(t *testing.T, c hSudokuCase, binary string, server bool, port, proxyPort int)
		skip         func(c hSudokuCase) bool
	}
	startBox := func(t *testing.T, c hSudokuCase, binary string, server bool, port, proxyPort int) {
		if server {
			hStartPeer(t, c.boxServer(t, port), port, binary, "run")
		} else {
			hStartPeer(t, c.boxClient(t, port, proxyPort), proxyPort, binary, "run")
		}
	}
	startReference := func(t *testing.T, c hSudokuCase, binary string, server bool, port, proxyPort int) {
		if server {
			hStartPeer(t, c.reference(t, "server", port, 0), port, binary)
		} else {
			hStartPeer(t, c.reference(t, "client", port, proxyPort), proxyPort, binary)
		}
	}
	var peers []peer
	for _, binary := range hPeerBinaries("HIDDIFY_SUDOKU_OLD") {
		peers = append(peers, peer{filepath.Base(binary), binary, startBox, func(hSudokuCase) bool { return false }})
	}
	for _, binary := range hPeerBinaries("HIDDIFY_SUDOKU_REF") {
		peers = append(peers, peer{filepath.Base(binary), binary, startReference, func(hSudokuCase) bool { return false }})
	}
	for _, binary := range hPeerBinaries("HIDDIFY_SUDOKU_REF_V04") {
		peers = append(peers, peer{filepath.Base(binary), binary, startReference, func(c hSudokuCase) bool {
			return c.mask == "stream" || c.mask == "poll" || (c.mask == "auto" && c.clientMask != "ws")
		}})
	}
	if len(peers) == 0 {
		t.Skip("HIDDIFY_SUDOKU_OLD, HIDDIFY_SUDOKU_REF and HIDDIFY_SUDOKU_REF_V04 are not set")
	}
	for _, peer := range peers {
		for _, c := range hSudokuCases() {
			if peer.skip(c) {
				continue
			}
			for _, oldServer := range []bool{true, false} {
				t.Run(peer.name+map[bool]string{true: "-server/", false: "-client/"}[oldServer]+c.name, func(t *testing.T) {
					port, proxyPort := hFreeTCPPort(t), hFreeTCPPort(t)
					if oldServer {
						peer.start(t, c, peer.binary, true, port, 0)
						hStartInteropBox(t, c.boxClient(t, port, proxyPort), nil)
					} else {
						hStartInteropBox(t, c.boxServer(t, port), nil)
						peer.start(t, c, peer.binary, false, port, proxyPort)
					}
					// older Hiddify clients never sent the end of a plain connection, and a WebSocket has no half close
					webSocket := (c.mask == "ws" || c.clientMask == "ws") && c.mux != "on"
					hSudokuLoad(t, proxyPort, 512*1024, oldServer && !webSocket)
				})
			}
		}
	}
}
