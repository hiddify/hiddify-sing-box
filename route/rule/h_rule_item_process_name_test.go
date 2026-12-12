package rule

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"

	"github.com/stretchr/testify/require"
)

func TestH_ProcessRuleCaseOnWindows(t *testing.T) {
	t.Parallel()
	processPath, lowerPath := "/opt/Office/OUTLOOK.EXE", "/opt/office/outlook.exe"
	if C.IsWindows {
		processPath = `C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE`
		lowerPath = `c:\program files\microsoft office\root\office16\outlook.exe`
	}
	metadata := &adapter.InboundContext{
		ProcessInfo: &adapter.ConnectionOwner{ProcessPaths: []string{processPath}},
	}
	nameRule := NewProcessItem([]string{"outlook.exe"})
	pathRule := NewProcessPathItem([]string{lowerPath})
	// Windows file names are case-insensitive; other systems match exactly.
	require.Equal(t, C.IsWindows, nameRule.Match(metadata))
	require.Equal(t, C.IsWindows, pathRule.Match(metadata))
	require.True(t, NewProcessItem([]string{"OUTLOOK.EXE"}).Match(metadata))
	require.True(t, NewProcessPathItem([]string{processPath}).Match(metadata))
	require.False(t, NewProcessItem([]string{"word.exe"}).Match(metadata))
	require.Equal(t, "process_name=outlook.exe", nameRule.String())
	// The Windows folding itself, checked on every platform so CI on Linux
	// also fails without the fix.
	require.Equal(t, "c:\\program files\\outlook.exe", foldProcessName(`C:\Program Files\OUTLOOK.EXE`, true))
	require.Equal(t, "OUTLOOK.EXE", foldProcessName("OUTLOOK.EXE", false))
}
