package telemost

import (
	"encoding/json"
	"regexp"
)

// The page of Telemost as it was before globalParams. It is still read when the new form is not
// found, so a server that gets the old page goes on as before.
var (
	legacyStatePattern  = regexp.MustCompile(`<script[^>]*id="preloaded-state"[^>]*>([\s\S]*?)</script>`)
	legacyBundlePattern = regexp.MustCompile(`https://telemost\.yastatic\.net/s3/telemost/_/main\.\w+\.[a-f0-9]+\.js`)
)

func legacyAppVersion(page []byte) string {
	match := legacyStatePattern.FindSubmatch(page)
	if match == nil {
		return ""
	}
	var state struct {
		Config struct {
			AppVersion string `json:"appVersion"`
		} `json:"config"`
		AppVersion string `json:"appVersion"`
	}
	if json.Unmarshal(match[1], &state) != nil {
		return ""
	}
	if state.Config.AppVersion != "" {
		return state.Config.AppVersion
	}
	return state.AppVersion
}
