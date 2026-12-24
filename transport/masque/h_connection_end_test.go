//go:build with_gvisor

package masque

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

// hErrorLog keeps the errors the tunnel logs.
type hErrorLog struct {
	logger.ContextLogger
	access sync.Mutex
	lines  []string
}

func (l *hErrorLog) ErrorContext(_ context.Context, args ...any) {
	l.access.Lock()
	defer l.access.Unlock()
	l.lines = append(l.lines, fmt.Sprint(args...))
}

func (l *hErrorLog) reads() (lines []string) {
	l.access.Lock()
	defer l.access.Unlock()
	for _, line := range l.lines {
		if strings.Contains(line, "from IP connection") {
			lines = append(lines, line)
		}
	}
	return
}

// hBlockedLog holds what connect-ip-go logs until released is closed, and with it the goroutine that
// marks a connection as closed: it logs first.
type hBlockedLog struct{ released chan struct{} }

func (l hBlockedLog) Write(p []byte) (int, error) {
	<-l.released
	return len(p), nil
}

// An idle tunnel, which has no stall watch, leaves its connection at the first error when QUIC gives
// it up, however late connect-ip-go marks it as closed. The read loop used to read the ended
// connection again and again until then, and logged each error (hiddify-app#3061).
func TestH_IdleTimeoutEndsConnection(t *testing.T) {
	released := make(chan struct{})
	release := sync.OnceFunc(func() { close(released) })
	output := log.Writer()
	log.SetOutput(hBlockedLog{released})
	t.Cleanup(func() {
		release()
		log.SetOutput(output)
	})
	internet := hNewInternetIdle(t, time.Second)
	errorLog := &hErrorLog{ContextLogger: logger.NOP()}
	tunnel := hInternetTunnel(t, internet, func(options *TunnelOptions) { options.UDPKeepalivePeriod = 0 })
	tunnel.logger = errorLog
	require.NoError(t, tunnel.Start(true))
	require.Eventually(t, func() bool { return internet.conns.Load() >= 2 }, 15*time.Second, 5*time.Millisecond)
	reads := errorLog.reads()
	require.LessOrEqual(t, len(reads), 1, "one error for the connection")
	for _, line := range reads {
		require.Contains(t, line, "connection closed while reading")
	}
	release()
	n, err := hGet(tunnel, 5000)
	require.NoError(t, err)
	require.EqualValues(t, 5000, n)
}
