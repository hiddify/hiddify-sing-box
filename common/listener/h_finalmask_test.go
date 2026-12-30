package listener

import (
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/hiddify/finalmask"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

func hSudoku(ascii string) *option.FinalMaskOptions {
	return &option.FinalMaskOptions{TCP: []option.FinalMaskItem{{Type: "sudoku", Settings: []byte(`{"password": "p", "ascii": "` + ascii + `"}`)}}}
}

// A setting that a mask reads only when a connection comes fails the start, not the first client.
func TestH_WrongMaskFailsTheStart(t *testing.T) {
	listen := badoption.Addr(netip.MustParseAddr("127.0.0.1"))
	for ascii, reason := range map[string]string{"prefer_ascii": "", "typo": "invalid sudoku ascii mode"} {
		l := New(Options{Context: t.Context(), Logger: logger.NOP(), Listen: option.ListenOptions{Listen: &listen, FinalMask: hSudoku(ascii)}})
		tcpListener, err := l.ListenTCP()
		if reason != "" {
			require.ErrorContains(t, err, reason)
			continue
		}
		require.NoError(t, err)
		tcpListener.Close()
	}
}

// A connection the masks refuse is closed, and the listener takes the next one.
func TestH_RefusedConnectionKeepsTheListener(t *testing.T) {
	masks, err := finalmask.Build(hSudoku("typo"))
	require.NoError(t, err)
	tcpListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	masked := &hMaskedListener{tcpListener, masks, logger.NOP()}
	ended := make(chan error, 1)
	go func() {
		_, err := masked.Accept()
		ended <- err
	}()
	for range 2 {
		client, err := net.Dial("tcp", tcpListener.Addr().String())
		require.NoError(t, err)
		require.NoError(t, client.SetReadDeadline(time.Now().Add(5*time.Second)))
		_, err = client.Read(make([]byte, 1))
		require.ErrorIs(t, err, io.EOF)
		client.Close()
	}
	require.Empty(t, ended)
	masked.Close()
	require.ErrorIs(t, <-ended, net.ErrClosed)
}
