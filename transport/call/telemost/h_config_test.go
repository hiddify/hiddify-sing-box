package telemost

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

type hPages map[string]string

func (p hPages) RoundTrip(request *http.Request) (*http.Response, error) {
	page, found := p[request.URL.String()]
	status := http.StatusOK
	if !found {
		status = http.StatusNotFound
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(page)), Request: request}, nil
}

// The versions a joining client must give are read from the page of Telemost in its new form and
// in the old one, and are pinned ones when neither is found: the connect is not given up then.
func TestH_TelemostConfig(t *testing.T) {
	const (
		home    = "https://telemost.yandex.ru/"
		oldFile = "https://telemost.yastatic.net/s3/telemost/_/main.ru.0a1b2c.js"
	)
	pinned := TelemostConfig{fallbackAppVersion, fallbackSDKVersion}
	for name, test := range map[string]struct {
		pages hPages
		want  TelemostConfig
	}{
		"new page": {hPages{
			home:                            `<script>var globalParams = {"version":"212.1.0","a":{"b":1}};</script><script src="//yastatic.net/x/app.js"></script>`,
			"https://yastatic.net/x/app.js": `x;buildInfo={version:"5.29.1"`,
		}, TelemostConfig{"212.1.0", "5.29.1"}},
		"old page": {hPages{
			home:    `<script type="application/json" id="preloaded-state">{"config":{"appVersion":"190.0.0"}}</script><script src="` + oldFile + `">`,
			oldFile: `"@yandex-video-platform/goloom-sdk":"5.12.0"`,
		}, TelemostConfig{"190.0.0", "5.12.0"}},
		"another page": {hPages{home: `<html>captcha</html>`}, pinned},
		"broken page":  {hPages{home: `var globalParams = {"version":`}, pinned},
		"no page":      {hPages{}, pinned},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, test.want, fetchConfig(&http.Client{Transport: test.pages}, logger.NOP()))
		})
	}
}
