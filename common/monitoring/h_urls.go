package monitoring

import (
	"slices"
	"strings"

	"github.com/sagernet/sing-box/option"
)

// The test URLs. A cycle tries them in order until one gets an answer through some outbound, and
// the next cycles start from that one (currentLinkIndex). The app builds them from its connection
// test URL setting and from a subscription's connection-test-url header, so switching between
// such profiles changes them: a hot reload replaces them in place (SetURLs) instead of restarting
// the core and dropping its connections.

// urlsOf is the test URLs of options: the default one when none is set.
func urlsOf(urls []string) []string {
	if len(urls) == 0 {
		return []string{defaultURLTest}
	}
	return slices.Clone(urls)
}

// testURLs is the current list of test URLs: never empty, never changed in place.
func (m *OutboundMonitoring) testURLs() []string {
	return *m.urls.Load()
}

// currentURL is the test URL a test uses now. The index can be from a longer list replaced since.
func (m *OutboundMonitoring) currentURL() string {
	urls := m.testURLs()
	return urls[int(m.currentLinkIndex.Load())%len(urls)]
}

// SetURLs replaces the test URLs of the running monitoring. New URLs test every outbound again at
// once: a result against the old ones does not say whether the new ones answer (in a region where
// the old URL is blocked, every outbound has failed), and the groups pick by the results. The same
// URLs change nothing.
func (m *OutboundMonitoring) SetURLs(options option.MonitoringOptions) {
	urls := urlsOf(options.URLs)
	m.access.Lock()
	if slices.Equal(urls, m.testURLs()) {
		m.access.Unlock()
		return
	}
	m.urls.Store(&urls)
	m.currentLinkIndex.Store(0)
	running := m.started && !m.closed
	m.access.Unlock()
	m.logger.Info("MONITORING test URLs: ", strings.Join(urls, ", "))
	if running {
		m.retestEvery("the test URLs changed")
	}
}
