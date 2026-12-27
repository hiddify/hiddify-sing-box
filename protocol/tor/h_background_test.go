package tor

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// TestMain is the tor program too: the outbound under test starts this binary.
func TestMain(m *testing.M) {
	if i := slices.Index(os.Args, "--ControlPortWriteToFile"); i >= 0 {
		fakeTor(os.Args[i+1])
		return
	}
	os.Exit(m.Run())
}

func fakeTor(portFile string) {
	directory := filepath.Dir(portFile)
	started, _ := os.OpenFile(filepath.Join(directory, "started"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	fmt.Fprintln(started, os.Getpid())
	started.Close()
	// one tor for each data directory, as the real one
	lock := filepath.Join(directory, "running")
	file, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		os.WriteFile(filepath.Join(directory, "two at once"), nil, 0o600)
		os.Exit(1)
	}
	file.Close()
	if _, err = os.Stat(filepath.Join(directory, "fail")); err == nil {
		os.Remove(lock)
		os.Exit(1)
	}
	delay, _ := time.ParseDuration(os.Getenv("FAKE_TOR_DELAY"))
	time.Sleep(delay)
	socks, _ := net.Listen("tcp", "127.0.0.1:0")
	go fakeSocks(socks)
	controlListener, _ := net.Listen("tcp", "127.0.0.1:0")
	os.WriteFile(portFile, []byte("PORT="+controlListener.Addr().String()+"\n"), 0o600)
	conn, _ := controlListener.Accept()
	scanner := bufio.NewScanner(conn)
	for scanner.Scan() {
		switch command := scanner.Text(); {
		case strings.HasPrefix(command, "PROTOCOLINFO"):
			io.WriteString(conn, "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250-VERSION Tor=\"0.4.9\"\r\n250 OK\r\n")
		case strings.HasPrefix(command, "GETINFO"):
			io.WriteString(conn, "250-net/listeners/socks=\""+socks.Addr().String()+"\"\r\n250 OK\r\n")
		case strings.HasPrefix(command, "SETCONF DisableNetwork"):
			io.WriteString(conn, "250 OK\r\n")
			bootstrap, _ := time.ParseDuration(os.Getenv("FAKE_TOR_BOOTSTRAP"))
			time.AfterFunc(bootstrap, func() {
				io.WriteString(conn, "650 STATUS_CLIENT NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\"\r\n")
			})
		case strings.HasPrefix(command, "SETCONF PortInUse"):
			if _, err := os.Stat(filepath.Join(directory, "in use")); err == nil {
				os.Remove(filepath.Join(directory, "in use"))
				io.WriteString(conn, "553 Unable to set option: Failed to bind one of the listener ports.\r\n")
				continue
			}
			io.WriteString(conn, "250 OK\r\n")
		case strings.HasPrefix(command, "SETCONF NoSuchOption"):
			io.WriteString(conn, "552 Unrecognized option: Unknown option 'NoSuchOption'.  Failing.\r\n")
		case strings.HasPrefix(command, "SIGNAL HALT"):
			io.WriteString(conn, "250 OK\r\n")
			if os.Getenv("FAKE_TOR_HANGS") != "" {
				select {}
			}
			os.Remove(lock)
			return
		default:
			io.WriteString(conn, "250 OK\r\n")
		}
	}
	os.Remove(lock)
}

func fakeSocks(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			buffer := make([]byte, 300)
			conn.Read(buffer)
			conn.Write([]byte{5, 0})
			conn.Read(buffer)
			conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 1})
			io.Copy(conn, conn)
		}()
	}
}

func startTor(t *testing.T, directory string, options ...string) (*Outbound, *adapter.Scope) {
	t.Helper()
	executable, err := os.Executable()
	require.NoError(t, err)
	torrc := make(map[string]string)
	for _, name := range options {
		torrc[name] = "1"
	}
	created, err := NewOutbound(t.Context(), nil, log.NewNOPFactory().NewLogger("tor"), "tor", option.TorOutboundOptions{ExecutablePath: executable, DataDirectory: directory, Options: torrc})
	require.NoError(t, err)
	outbound := created.(*Outbound)
	scope := adapter.NewScope(t.Context(), log.NewNOPFactory().NewLogger("scope"))
	t.Cleanup(func() { scope.Close() })
	for _, stage := range []adapter.StartStage{adapter.StartStateInitialize, adapter.StartStateStart} {
		require.NoError(t, outbound.Start(stage, scope))
	}
	return outbound, scope
}

func dialTor(ctx context.Context, outbound *Outbound) error {
	conn, err := outbound.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("example.com", 80))
	if err == nil {
		conn.Close()
	}
	return err
}

func pids(t *testing.T, directory string) []string {
	content, _ := os.ReadFile(filepath.Join(directory, "started"))
	return strings.Fields(string(content))
}

func killTor(t *testing.T, directory string) {
	t.Helper()
	all := pids(t, directory)
	var pid int
	fmt.Sscan(all[len(all)-1], &pid)
	os.Remove(filepath.Join(directory, "running"))
	process, err := os.FindProcess(pid)
	require.NoError(t, err)
	require.NoError(t, process.Kill())
}

func requireReady(t *testing.T, outbound *Outbound) {
	t.Helper()
	require.Eventually(t, func() bool { return outbound.Status() == adapter.StatusReady && outbound.StatusError() == nil }, 5*time.Second, 5*time.Millisecond)
}

func TestH_ReadyWhenConnectedToTheTorNetwork(t *testing.T) {
	t.Setenv("FAKE_TOR_BOOTSTRAP", "1s")
	outbound, _ := startTor(t, t.TempDir())
	require.NoError(t, dialTor(t.Context(), outbound)) // tor holds it until then
	require.Equal(t, adapter.StatusConnecting, outbound.Status())
	requireReady(t, outbound)
}

func TestH_SlowTorDoesNotHoldTheService(t *testing.T) {
	t.Setenv("FAKE_TOR_DELAY", "3s") // bine gives up after two
	start := time.Now()
	outbound, _ := startTor(t, t.TempDir())
	require.Less(t, time.Since(start), time.Second)
	require.Equal(t, adapter.StatusConnecting, outbound.Status())
	require.NoError(t, dialTor(t.Context(), outbound)) // a connection that comes meanwhile waits
	requireReady(t, outbound)
	require.GreaterOrEqual(t, time.Since(start), 3*time.Second)
}

func TestH_LateEventOfAnEndedTorIsIgnored(t *testing.T) {
	state := newTorState()
	run := state.run()
	require.True(t, state.setConnected(run))
	require.False(t, state.setConnected(run)) // not new
	state.ended()
	state.start()
	require.False(t, state.setConnected(run))
	require.False(t, state.connected)
	require.True(t, state.setConnected(state.run()))
}

func TestH_WaitingConnectionEndsWithItsContext(t *testing.T) {
	t.Setenv("FAKE_TOR_DELAY", "10s")
	outbound, _ := startTor(t, t.TempDir())
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, dialTor(ctx, outbound), context.DeadlineExceeded)
}

func TestH_DeadTorIsStartedAgain(t *testing.T) {
	directory := t.TempDir()
	outbound, _ := startTor(t, directory)
	require.NoError(t, dialTor(t.Context(), outbound))
	requireReady(t, outbound)
	killTor(t, directory)
	require.Eventually(t, func() bool { return outbound.Status() == adapter.StatusReconnecting && outbound.StatusError() != nil }, 5*time.Second, time.Millisecond)
	require.ErrorContains(t, outbound.StatusError(), "tor ended: ") // "signal: killed", or "exit status 1" on Windows
	require.NoError(t, dialTor(t.Context(), outbound))              // waits for the next one
	require.Len(t, pids(t, directory), 2)
	requireReady(t, outbound)
}

func TestH_FailingTorIsNotFatal(t *testing.T) {
	directory := t.TempDir()
	fail := filepath.Join(directory, "fail")
	require.NoError(t, os.WriteFile(fail, nil, 0o600))
	outbound, _ := startTor(t, directory)
	require.Eventually(t, func() bool { return len(pids(t, directory)) >= 3 }, 8*time.Second, 5*time.Millisecond)
	require.Equal(t, adapter.StatusConnecting, outbound.Status()) // it is tried again
	require.ErrorContains(t, outbound.StatusError(), "tor ended while starting: exit status 1")
	require.NoError(t, os.Remove(fail))
	require.NoError(t, dialTor(t.Context(), outbound)) // waits for the next start
	requireReady(t, outbound)
}

func TestH_NoWaitForAStartThatIsFarOff(t *testing.T) {
	outbound := &Outbound{clientState: newTorState()}
	outbound.clientState.failed(os.ErrInvalid, time.Now().Add(time.Minute))
	start := time.Now()
	require.ErrorIs(t, dialTorClient(t, outbound), os.ErrInvalid)
	require.Less(t, time.Since(start), time.Second)
}

func dialTorClient(t *testing.T, outbound *Outbound) error {
	_, err := outbound.waitClient(t.Context())
	return err
}

func TestH_PortInUseIsTriedAgain(t *testing.T) {
	directory := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(directory, "in use"), nil, 0o600))
	outbound, _ := startTor(t, directory, "PortInUse")
	require.NoError(t, dialTor(t.Context(), outbound))
	require.Len(t, pids(t, directory), 2)
}

func TestH_RefusedOptionIsNotTriedForever(t *testing.T) {
	directory := t.TempDir()
	outbound, _ := startTor(t, directory, "NoSuchOption")
	require.Eventually(t, func() bool { return outbound.Status() == adapter.StatusFailed }, 5*time.Second, 10*time.Millisecond)
	time.Sleep(2 * time.Second)
	require.Len(t, pids(t, directory), 1)
	require.ErrorContains(t, dialTor(t.Context(), outbound), "Unknown option 'NoSuchOption'")
}

func TestH_CloseEndsTheConnectionsThatWait(t *testing.T) {
	t.Setenv("FAKE_TOR_DELAY", "30s")
	outbound, scope := startTor(t, t.TempDir())
	failed := make(chan error, 1)
	go func() { failed <- dialTor(t.Context(), outbound) }()
	time.Sleep(200 * time.Millisecond)
	go scope.Close()
	select {
	case err := <-failed:
		require.ErrorIs(t, err, errTorClosed)
	case <-time.After(2 * time.Second):
		t.Fatal("still waiting")
	}
}

func TestH_NoTorIsLeftAfterClose(t *testing.T) {
	for name, environment := range map[string][2]string{
		"running":        {"FAKE_TOR_DELAY", "0s"},
		"still starting": {"FAKE_TOR_DELAY", "30s"},
		"does not end":   {"FAKE_TOR_HANGS", "1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(environment[0], environment[1])
			directory := t.TempDir()
			outbound, scope := startTor(t, directory)
			if name == "still starting" {
				require.Eventually(t, func() bool { return len(pids(t, directory)) == 1 }, 5*time.Second, 10*time.Millisecond)
			} else {
				require.NoError(t, dialTor(t.Context(), outbound))
			}
			start := time.Now()
			require.NoError(t, scope.Close())
			require.Less(t, time.Since(start), torStopTimeout+2*time.Second)
			var pid int
			fmt.Sscan(pids(t, directory)[0], &pid)
			_, err := os.Stat(fmt.Sprint("/proc/", pid))
			if _, noProc := os.Stat("/proc/self"); noProc == nil {
				require.ErrorIs(t, err, os.ErrNotExist)
			}
			left, _ := filepath.Glob(filepath.Join(directory, "control-port-*"))
			require.Empty(t, left)
		})
	}
}

func TestH_ReloadsShareTheDataDirectory(t *testing.T) {
	directory := t.TempDir()
	for range 5 {
		outbound, scope := startTor(t, directory)
		require.NoError(t, dialTor(t.Context(), outbound))
		require.NoError(t, scope.Close())
	}
	require.NoFileExists(t, filepath.Join(directory, "two at once"))
	require.Len(t, pids(t, directory), 5)
}
