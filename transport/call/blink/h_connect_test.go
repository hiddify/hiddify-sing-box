package blink

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/call/common"
	"github.com/sagernet/sing-box/transport/call/tunnel"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service/filemanager"

	"github.com/stretchr/testify/require"
)

const hCookies = "blink_access_token=access-0; blink_access_token_expires_at=99999999999; blink_refresh_token=refresh-0"

// hLog keeps what is logged at every level.
type hLog struct {
	log.ContextLogger
	access sync.Mutex
	text   strings.Builder
}

func newHLog(t *testing.T) *hLog {
	l := &hLog{ContextLogger: log.NewNOPFactory().Logger()}
	t.Cleanup(func() {
		if t.Failed() {
			t.Log(l)
		}
	})
	return l
}

func (l *hLog) add(args []any) {
	l.access.Lock()
	defer l.access.Unlock()
	l.text.WriteString(time.Now().Format("05.000 "))
	for _, arg := range args {
		switch value := arg.(type) {
		case error:
			l.text.WriteString(value.Error())
		case string:
			l.text.WriteString(value)
		}
	}
	l.text.WriteString("\n")
}
func (l *hLog) Debug(args ...any) { l.add(args) }
func (l *hLog) Info(args ...any)  { l.add(args) }
func (l *hLog) Warn(args ...any)  { l.add(args) }
func (l *hLog) Error(args ...any) { l.add(args) }
func (l *hLog) String() string {
	l.access.Lock()
	defer l.access.Unlock()
	return l.text.String()
}

func hAccept() tunnel.AcceptHandlers {
	echo := func(conn net.Conn, _ string) {
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}
	return tunnel.AcceptHandlers{TCP: echo, UDP: echo}
}

func hConfig(b *hBlink, mode string, logger *hLog) Config {
	return Config{JoinLink: "blink://4242", CookieString: hCookies, Mode: mode, ReadBuffer: 32768, Dialer: N.SystemDialer, Logger: logger, httpClient: b.http, rejoinDelay: 50 * time.Millisecond}
}

func hEcho(t *testing.T, bridge *tunnel.RelayBridge, size int) {
	t.Helper()
	var conn net.Conn
	require.Eventually(t, func() bool { // what is sent before the other side is in the call is lost
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		var err error
		conn, err = bridge.DialContext(ctx, "example.com:443")
		return err == nil
	}, 20*time.Second, 10*time.Millisecond)
	defer conn.Close()
	sent := make([]byte, size)
	_, _ = rand.Read(sent)
	go func() { _, _ = conn.Write(sent) }()
	received := make([]byte, size)
	read := make(chan error, 1)
	go func() { _, err := io.ReadFull(conn, received); read <- err }()
	select {
	case err := <-read:
		require.NoError(t, err)
	case <-time.After(30 * time.Second):
		t.Fatal("the echo did not come back")
	}
	require.True(t, bytes.Equal(sent, received))
}

func hUDPEcho(t *testing.T, bridge *tunnel.RelayBridge) {
	t.Helper()
	packetConn, err := bridge.ListenPacket(context.Background(), "1.1.1.1:53")
	require.NoError(t, err)
	conn := bufio.NewBindPacketConn(packetConn, M.ParseSocksaddr("1.1.1.1:53"))
	defer conn.Close()
	_, err = conn.Write([]byte("query"))
	require.NoError(t, err)
	answer := make(chan string, 1)
	go func() {
		buffer := make([]byte, 100)
		n, _ := conn.Read(buffer)
		answer <- string(buffer[:n])
	}()
	select {
	case got := <-answer:
		require.Equal(t, "query", got)
	case <-time.After(20 * time.Second):
		t.Fatal("the datagram did not come back")
	}
}

func hJoin(t *testing.T, b *hBlink, mode string, logger *hLog) (*tunnel.RelayBridge, func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	bridge, leave, err := ConnectJoiner(ctx, hConfig(b, mode, logger))
	require.NoError(t, err, "%s", logger)
	return bridge, leave
}

// Both sides meet in a call and carry TCP and UDP, whatever mode the joiner takes: the creator
// finds it out. A joiner that leaves makes place for the next.
func TestH_BlinkCarriesTraffic(t *testing.T) {
	for _, modes := range []struct{ creator, joiner string }{
		{"", "dc"}, {"", ""}, {"", "video"}, {"", "video+kcp"}, {"dc", "dc"}, {"video", "video"}, {"video+kcp", "video+kcp"},
	} {
		t.Run(modes.creator+"<-"+modes.joiner, func(t *testing.T) {
			b := newHBlink(t)
			logger := newHLog(t)
			leave, joinLink, err := ConnectCreator(context.Background(), hConfig(b, modes.creator, logger), hAccept())
			require.NoError(t, err)
			defer leave()
			require.Equal(t, "blink://4242", joinLink)
			for range 2 {
				bridge, leaveJoiner := hJoin(t, b, modes.joiner, logger)
				hEcho(t, bridge, 100000)
				hUDPEcho(t, bridge)
				bridge.Close()
				leaveJoiner()
			}
			require.NotContains(t, logger.String(), "access-0")
			require.NotContains(t, logger.String(), "refresh-0")
		})
	}
}

// The signaling connection alone can drop: the session is resumed and the tunnel stays.
func TestH_BlinkResumesSignaling(t *testing.T) {
	b, logger := newHBlink(t), newHLog(t)
	leave, _, err := ConnectCreator(context.Background(), hConfig(b, "", logger), hAccept())
	require.NoError(t, err)
	defer leave()
	bridge, leaveJoiner := hJoin(t, b, "dc", logger)
	defer leaveJoiner()
	for cuts := 1; cuts <= 3; cuts++ { // the first comes while the tracks are still negotiated
		hEcho(t, bridge, 1000)
		b.cut()
		require.Eventually(t, func() bool { return b.count(&b.resumed) >= 2*cuts }, 10*time.Second, 20*time.Millisecond)
	}
	hEcho(t, bridge, 1000)
	require.Equal(t, 2, b.count(&b.joined))
}

// When the service ends the call, both sides join again and the same bridge goes on.
func TestH_BlinkJoinsAgain(t *testing.T) {
	for _, mode := range []string{"dc", "video", "video+kcp"} {
		t.Run(mode, func(t *testing.T) {
			b, logger := newHBlink(t), newHLog(t)
			leave, _, err := ConnectCreator(context.Background(), hConfig(b, "", logger), hAccept())
			require.NoError(t, err)
			defer leave()
			bridge, leaveJoiner := hJoin(t, b, mode, logger)
			defer leaveJoiner()
			hEcho(t, bridge, 1000)
			b.kickAll()
			require.Eventually(t, func() bool { return strings.Count(logger.String(), "joined the call again") == 2 }, 20*time.Second, 20*time.Millisecond)
			time.Sleep(2 * time.Second) // a dial made before the new tunnel is up is lost with the old one
			hEcho(t, bridge, 10000)
		})
	}
}

// The media connection can fail while the signaling stays: both sides join again too.
func TestH_BlinkJoinsAgainWhenMediaFails(t *testing.T) {
	if testing.Short() {
		t.Skip("takes the half minute after which a connection has failed")
	}
	b, logger := newHBlink(t), newHLog(t)
	leave, _, err := ConnectCreator(context.Background(), hConfig(b, "", logger), hAccept())
	require.NoError(t, err)
	defer leave()
	bridge, leaveJoiner := hJoin(t, b, "dc", logger)
	defer leaveJoiner()
	hEcho(t, bridge, 1000)
	b.media.down.Store(true)
	require.Eventually(t, func() bool { return strings.Count(logger.String(), "PC state: failed") >= 2 }, 90*time.Second, 50*time.Millisecond)
	b.media.down.Store(false)
	require.Eventually(t, func() bool { return strings.Count(logger.String(), "joined the call again") >= 2 }, 90*time.Second, 50*time.Millisecond)
	time.Sleep(2 * time.Second)
	hEcho(t, bridge, 10000)
}

// Leaving ends the loop: nobody joins after it.
func TestH_BlinkLeaveEndsTheCall(t *testing.T) {
	b, logger := newHBlink(t), newHLog(t)
	leave, _, err := ConnectCreator(context.Background(), hConfig(b, "", logger), hAccept())
	require.NoError(t, err)
	leave()
	time.Sleep(500 * time.Millisecond)
	require.Equal(t, 1, b.count(&b.joined))
}

func TestH_BlinkRefusesAMode(t *testing.T) {
	require.Error(t, CheckMode("audio"))
	require.Error(t, CheckMode("dc+kcp"))
	b := newHBlink(t)
	_, _, err := ConnectJoiner(context.Background(), hConfig(b, "audio", newHLog(t)))
	require.ErrorContains(t, err, "unknown blink mode")
}

func hStoredContext(t *testing.T) (context.Context, string) {
	base := t.TempDir()
	return filemanager.WithDefault(context.Background(), base, t.TempDir(), os.Getuid(), os.Getgid()), filepath.Join(base, common.CredentialsDirectory, "blink.json")
}

// Without tokens the user is asked to log in, and the login is kept for the next start.
func TestH_BlinkLoginIsKept(t *testing.T) {
	defer func(interval time.Duration) { loginPollInterval = interval }(loginPollInterval)
	loginPollInterval = 10 * time.Millisecond
	b, logger := newHBlink(t), newHLog(t)
	ctx, path := hStoredContext(t)
	go func() {
		time.Sleep(50 * time.Millisecond)
		b.access.Lock()
		b.approved = true
		b.access.Unlock()
	}()
	account, err := newCredentials(ctx, "blink.json", "", b.http, logger)
	require.NoError(t, err)
	require.Contains(t, logger.String(), "https://blinkmap.com/deeplink/webapp/login?wat=login-token")
	chatID, err := account.createChat("chat")
	require.NoError(t, err)
	require.EqualValues(t, 4242, chatID)
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(content), "refresh-1")

	account, err = newCredentials(ctx, "blink.json", "", b.http, logger)
	require.NoError(t, err)
	_, err = account.connectCall(4242)
	require.NoError(t, err)
	require.NotContains(t, logger.String(), "access-")
	require.NotContains(t, logger.String(), "refresh-1")

	// the login ends with the connect
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	_, err = newCredentials(ctx, "other.json", "", b.http, logger)
	require.ErrorIs(t, err, context.Canceled)
}

// Two calls can share a file. A refresh token works once, so the second takes what the first saved.
func TestH_BlinkSharedFileIsRefreshedOnce(t *testing.T) {
	b, logger := newHBlink(t), newHLog(t)
	ctx, _ := hStoredContext(t)
	expired := "blink_access_token=old; blink_access_token_expires_at=1; blink_refresh_token=refresh-0"
	var accounts []*credentials
	for range 4 {
		account, err := newCredentials(ctx, "blink.json", expired, b.http, logger)
		require.NoError(t, err)
		accounts = append(accounts, account)
	}
	var group sync.WaitGroup
	errs := make([]error, len(accounts))
	for i, account := range accounts {
		group.Go(func() { _, errs[i] = account.connectCall(4242) })
	}
	group.Wait()
	for _, err := range errs {
		require.NoError(t, err)
	}
	require.Equal(t, 1, b.refreshes)
}

// A token the service no longer takes is refreshed, though it has not run out.
func TestH_BlinkRefreshAfterRefusal(t *testing.T) {
	b, logger := newHBlink(t), newHLog(t)
	b.valid = "another"
	account, err := newCredentials(context.Background(), "", hCookies, b.http, logger)
	require.NoError(t, err)
	_, err = account.connectCall(4242)
	require.NoError(t, err)
	require.Equal(t, 1, b.refreshes)

	b.valid, b.refresh = "another", "another"
	_, err = account.connectCall(4242)
	require.True(t, IsUnauthorized(err))
	require.NotContains(t, err.Error(), "refresh-")

	_, err = newCredentials(context.Background(), "", "", b.http, logger)
	require.ErrorContains(t, err, "credentials_path")
}

func TestH_BlinkRooms(t *testing.T) {
	b := newHBlink(t)
	account, err := newCredentials(context.Background(), "", hCookies, b.http, newHLog(t))
	require.NoError(t, err)
	for _, room := range []string{"4242", "blink://4242", " blink://4242/ ", "https://blinkmap.com/x/join/KEY", "web.blinkmap.com/join/KEY/"} {
		chatID, err := account.resolveChatID(room)
		require.NoError(t, err, room)
		require.EqualValues(t, 4242, chatID)
	}
	_, err = account.resolveChatID("https://blinkmap.com/join/OTHER")
	require.ErrorContains(t, err, "not a member")
	for _, room := range []string{"", "blink://", "-5", "https://example.com/join/KEY"} {
		_, err = account.resolveChatID(room)
		require.Error(t, err, room)
	}
}
