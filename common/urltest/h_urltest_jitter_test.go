package urltest

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestH_Jitter(t *testing.T) {
	ms := time.Millisecond
	require.EqualValues(t, 0, Jitter(nil))
	require.EqualValues(t, 0, Jitter([]time.Duration{50 * ms}))
	require.EqualValues(t, 0, Jitter([]time.Duration{50 * ms, 50 * ms, 50 * ms}))
	// differences 10, 30, 20: mean 20
	require.EqualValues(t, 20, Jitter([]time.Duration{50 * ms, 60 * ms, 30 * ms, 50 * ms}))
}

// The round trips go over one connection; a server that answers at varying speed shows a jitter,
// and one that closes the connection after each answer cannot be measured.
func TestH_URLTestJitter(t *testing.T) {
	var count atomic.Int32
	delays := []time.Duration{0, 5, 45, 5, 45, 5}
	var connections atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(count.Add(1)) - 1
		time.Sleep(delays[i%len(delays)] * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.ConnState = func(conn net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.Start()
	defer server.Close()
	jitter, err := URLTestJitter(context.Background(), server.URL+"/generate_204", &hPlainDialer{})
	require.NoError(t, err)
	require.EqualValues(t, JitterSamples+1, count.Load())
	require.EqualValues(t, 1, connections.Load(), "one connection")
	require.InDelta(t, 40, int(jitter), 15)

	closing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer closing.Close()
	_, err = URLTestJitter(context.Background(), closing.URL, &hPlainDialer{})
	require.Error(t, err)

	_, err = URLTestJitter(context.Background(), server.URL, &hPlainDialer{refuse: true})
	require.Error(t, err)
}
