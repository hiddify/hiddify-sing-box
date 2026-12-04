package ipinfo

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/stretchr/testify/require"
)

// The providers are package values that the tests of every outbound share: fetching set the
// default user agent on the provider itself, a data race when two tests fetched at once. Run with
// -race.
func TestH_SharedProviderFetchesAtOnce(t *testing.T) {
	var agents sync.Map
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agents.Store(r.UserAgent(), true)
		w.Write([]byte("ok"))
	}))
	defer server.Close()
	provider := &BaseProvider{URL: server.URL}
	var wait sync.WaitGroup
	for range 4 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_, _, err := provider.fetchBody(context.Background(), nil)
			require.NoError(t, err)
		}()
	}
	wait.Wait()
	_, sent := agents.Load(C.DefaultBrowserAgent)
	require.True(t, sent, "the default user agent is sent")
	require.Empty(t, provider.UserAgent, "the shared provider is not written")
}
