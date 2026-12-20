package monitoring

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A hot reload can replace the test URLs with fewer while a cycle has moved on to a later one: a
// test then uses a URL of the new list, not an index past its end.
func TestCurrentURLAfterShorterList(t *testing.T) {
	m := &OutboundMonitoring{}
	three := urlsOf([]string{"http://a", "http://b", "http://c"})
	m.urls.Store(&three)
	m.currentLinkIndex.Store(2)
	require.Equal(t, "http://c", m.currentURL())

	one := urlsOf([]string{"http://new"})
	m.urls.Store(&one)
	require.Equal(t, "http://new", m.currentURL())

	require.Equal(t, []string{defaultURLTest}, urlsOf(nil), "no URLs: the default one")
}
