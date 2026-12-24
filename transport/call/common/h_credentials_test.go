package common

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sagernet/sing/service/filemanager"
	"github.com/stretchr/testify/require"
)

func hWorkingDirectory(t *testing.T) (context.Context, string) {
	base := t.TempDir()
	return filemanager.WithDefault(context.Background(), base, t.TempDir(), os.Getuid(), os.Getgid()), base
}

// A config can come from a subscription, so credentials_path cannot name a file elsewhere.
func TestH_CredentialsNameIsNoPath(t *testing.T) {
	for _, name := range []string{
		"..", ".", "../x.json", "a/b.json", "/etc/passwd", `..\x`, `C:\x`, "C:x", "file:stream", ".hidden",
		" /x", "a\x00b", "a\nb", "NUL?", strings.Repeat("a", 200),
	} {
		require.Error(t, CheckCredentialsName(name), "%q", name)
		_, err := NewCredentialsFile(context.Background(), name)
		require.Error(t, err, "%q", name)
	}
	for _, name := range []string{"", "blink.json", "my-account", "حساب.json"} {
		require.NoError(t, CheckCredentialsName(name), "%q", name)
	}
}

func TestH_CredentialsFileRoundTrip(t *testing.T) {
	ctx, base := hWorkingDirectory(t)
	file, err := NewCredentialsFile(ctx, "blink.json")
	require.NoError(t, err)
	entries, err := file.Load()
	require.NoError(t, err)
	require.Empty(t, entries)
	require.NoDirExists(t, filepath.Join(base, "data"), "a read makes nothing")

	require.NoError(t, file.Save([]Credential{{Name: "token", Value: "one"}}))
	require.NoError(t, file.Save([]Credential{{Name: "token", Value: "two"}}))
	entries, err = file.Load()
	require.NoError(t, err)
	require.Equal(t, []Credential{{Name: "token", Value: "two"}}, entries)

	directory := filepath.Join(base, CredentialsDirectory)
	left, err := os.ReadDir(directory)
	require.NoError(t, err)
	require.Len(t, left, 1, "no temporary file is left")
	if runtime.GOOS == "windows" {
		return
	}
	info, err := os.Stat(filepath.Join(directory, "blink.json"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	info, err = os.Stat(directory)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), info.Mode().Perm())

	// a file put there by hand is closed to others when it is read
	require.NoError(t, os.Chmod(filepath.Join(directory, "blink.json"), 0o644))
	_, err = file.Load()
	require.NoError(t, err)
	info, err = os.Stat(filepath.Join(directory, "blink.json"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

// A link in the folder does not lead out of it, neither to read nor to write.
func TestH_CredentialsFileLinkStaysInside(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need a privilege")
	}
	ctx, base := hWorkingDirectory(t)
	outside := filepath.Join(t.TempDir(), "outside.json")
	require.NoError(t, os.WriteFile(outside, []byte(`[{"name":"token","value":"theirs"}]`), 0o644))
	directory := filepath.Join(base, CredentialsDirectory)
	require.NoError(t, os.MkdirAll(directory, 0o700))
	require.NoError(t, os.Symlink(outside, filepath.Join(directory, "blink.json")))
	file, err := NewCredentialsFile(ctx, "blink.json")
	require.NoError(t, err)
	_, err = file.Load()
	require.Error(t, err)
	require.NoError(t, file.Save([]Credential{{Name: "token", Value: "ours"}})) // replaces the link itself
	content, err := os.ReadFile(outside)
	require.NoError(t, err)
	require.Contains(t, string(content), "theirs")
}

// An error is written to the log, so it does not quote the file.
func TestH_CredentialsErrorHasNoContent(t *testing.T) {
	ctx, base := hWorkingDirectory(t)
	directory := filepath.Join(base, CredentialsDirectory)
	require.NoError(t, os.MkdirAll(directory, 0o700))
	file, err := NewCredentialsFile(ctx, "blink.json")
	require.NoError(t, err)
	for _, content := range []string{"sekret", `{"sekret":1}`, `[{"name":"token","value":"sekret"`, strings.Repeat("sekret", 20000)} {
		require.NoError(t, os.WriteFile(filepath.Join(directory, "blink.json"), []byte(content), 0o600))
		_, err = file.Load()
		require.Error(t, err)
		require.NotContains(t, err.Error(), "sekret")
	}
}
