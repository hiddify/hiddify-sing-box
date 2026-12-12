package rule

import (
	"strings"

	C "github.com/sagernet/sing-box/constant"
)

// processMatchKey returns the key used to match process names and paths.
// Windows file names are case-insensitive, so a rule for "outlook.exe" must
// also match "OUTLOOK.EXE". Other systems keep exact matching.
func processMatchKey(name string) string {
	return foldProcessName(name, C.IsWindows)
}

// foldProcessName lower-cases name when foldCase is set. It is split from
// processMatchKey so the Windows behaviour can be tested on every platform.
func foldProcessName(name string, foldCase bool) string {
	if foldCase {
		return strings.ToLower(name)
	}
	return name
}
