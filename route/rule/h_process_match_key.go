package rule

import (
	"strings"

	C "github.com/sagernet/sing-box/constant"
)

// processMatchKey returns the key used to match process names and paths.
// Windows file names are case-insensitive, so a rule for "outlook.exe" must
// also match "OUTLOOK.EXE". Other systems keep exact matching.
func processMatchKey(name string) string {
	if C.IsWindows {
		return strings.ToLower(name)
	}
	return name
}
