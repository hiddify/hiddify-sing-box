package xhttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Two GETs of one session read the same upload queue: Xray's server panicked on it (eb697147).
func TestH_XHTTPServerRejectsDuplicateGet(t *testing.T) {
	server := hNewServer(t, `{"mode":"packet-up",`+hBase+`}`)
	ctx, cancel := context.WithCancel(t.Context())
	first := make(chan struct{})
	go func() {
		defer close(first)
		server.ServeHTTP(httptest.NewRecorder(), hRequest("GET", "/xh/s", nil, 150).WithContext(ctx))
	}()
	require.Eventually(t, func() bool {
		session, loaded := server.sessions.Load("s")
		return loaded && session.(*httpSession).downloadBound.Load()
	}, 5*time.Second, time.Millisecond)
	require.Equal(t, http.StatusForbidden, hServe(server, hRequest("GET", "/xh/s", nil, 150)).Code)
	_, loaded := server.sessions.Load("s")
	require.True(t, loaded, "the rejected GET keeps the session")
	cancel()
	select {
	case <-first:
	case <-time.After(5 * time.Second):
		t.Fatal("the first GET did not end")
	}
}
