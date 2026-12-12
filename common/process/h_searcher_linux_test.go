//go:build linux

package process

import (
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"

	"github.com/stretchr/testify/require"
)

func hFakeProcess(t *testing.T, environ string, mountNamespace string, flatpakInfo string) string {
	t.Helper()
	processPath := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(processPath, "environ"), []byte(environ), 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(processPath, "ns"), 0o700))
	require.NoError(t, os.Symlink(mountNamespace, filepath.Join(processPath, "ns", "mnt")))
	require.NoError(t, os.MkdirAll(filepath.Join(processPath, "root"), 0o700))
	if flatpakInfo != "" {
		require.NoError(t, os.WriteFile(filepath.Join(processPath, "root", ".flatpak-info"), []byte(flatpakInfo), 0o600))
	}
	return processPath
}

const hFirefoxFlatpakInfo = "[Application]\nname=org.mozilla.firefox\nruntime=runtime/org.freedesktop.Platform/x86_64/24.08\n\n[Instance]\ninstance-id=123\n"

func TestH_ProcessIdentitiesFlatpak(t *testing.T) {
	processPath := hFakeProcess(t, "", "mnt:[4026532000]", hFirefoxFlatpakInfo)
	identities := hProcessIdentities(processPath, "/app/lib/firefox/firefox")
	require.Equal(t, []string{"/app/lib/firefox/firefox", "flatpak:org.mozilla.firefox"}, identities)
	paths, packages := hSplitProcessPaths(identities)
	require.Equal(t, []string{"/app/lib/firefox/firefox"}, paths)
	require.Equal(t, []string{"org.mozilla.firefox"}, packages)
}

func TestH_ProcessIdentitiesHostNamespaceSkipsFlatpakInfo(t *testing.T) {
	self, err := os.Readlink("/proc/self/ns/mnt")
	require.NoError(t, err)
	processPath := hFakeProcess(t, "", self, hFirefoxFlatpakInfo)
	require.Equal(t, []string{"/usr/bin/firefox"}, hProcessIdentities(processPath, "/usr/bin/firefox"))
}

func TestH_ProcessIdentitiesAppImage(t *testing.T) {
	environ := "HOME=/home/u\x00APPDIR=/var/tmp/.mount_FooAbc\x00APPIMAGE=/home/u/Apps/Foo.AppImage\x00"
	self, err := os.Readlink("/proc/self/ns/mnt")
	require.NoError(t, err)
	processPath := hFakeProcess(t, environ, self, "")
	require.Equal(t,
		[]string{"/var/tmp/.mount_FooAbc/usr/bin/foo", "/home/u/Apps/Foo.AppImage"},
		hProcessIdentities(processPath, "/var/tmp/.mount_FooAbc/usr/bin/foo"))
	// A program the app started from outside its mount inherits APPIMAGE but is not the AppImage.
	require.Equal(t, []string{"/usr/bin/xdg-open"}, hProcessIdentities(processPath, "/usr/bin/xdg-open"))
}

func TestH_AppImageFile(t *testing.T) {
	exe := "/tmp/.mount_FooAbc/AppRun"
	require.Equal(t, "/home/u/Foo.AppImage", hAppImageFile([]byte("APPIMAGE=/home/u/Foo.AppImage\x00"), exe))
	require.Equal(t, "/home/u/Foo.AppImage", hAppImageFile([]byte("APPDIR=/tmp/.mount_FooAbc/\x00APPIMAGE=/home/u/Foo.AppImage"), exe))
	// Started by another AppImage: its own mount is not APPDIR.
	require.Equal(t, "", hAppImageFile([]byte("APPDIR=/tmp/.mount_BarXyz\x00APPIMAGE=/home/u/Bar.AppImage\x00"), exe))
	require.Equal(t, "", hAppImageFile([]byte("APPIMAGE=Foo.AppImage\x00"), exe))
	require.Equal(t, "", hAppImageFile([]byte("APPIMAGE=\x00"), exe))
	require.Equal(t, "", hAppImageFile(nil, exe))
}

func TestH_ParseFlatpakInfo(t *testing.T) {
	require.Equal(t, "org.mozilla.firefox", hParseFlatpakInfo([]byte(hFirefoxFlatpakInfo)))
	require.Equal(t, "", hParseFlatpakInfo([]byte("[Runtime]\nname=org.freedesktop.Platform\n")))
	require.Equal(t, "com.example.App", hParseFlatpakInfo([]byte("[Runtime]\nname=org.gnome.Platform\n[Application]\r\nname=com.example.App\r\n")))
	require.Equal(t, "com.example.App", hParseFlatpakInfo([]byte("[Application]\nname = com.example.App\n")))
	require.Equal(t, "", hParseFlatpakInfo([]byte("[Application]\nnamespace=x\n")))
	require.Equal(t, "", hParseFlatpakInfo(nil))
}

func TestH_ReadLimitedRejectsFIFOAndSymlink(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, ".flatpak-info")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	done := make(chan error, 1)
	go func() {
		_, err := hReadLimited(fifo, syscall.O_NOFOLLOW)
		done <- err
	}()
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("reading a FIFO blocked")
	}
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink("/dev/zero", link))
	_, err := hReadLimited(link, syscall.O_NOFOLLOW)
	require.Error(t, err)
	_, err = hReadLimited("/dev/zero", 0)
	require.Error(t, err)
}

func TestH_ReadLimitedCapsSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "big")
	require.NoError(t, os.WriteFile(path, make([]byte, hIdentityFileLimit+100), 0o600))
	data, err := hReadLimited(path, 0)
	require.NoError(t, err)
	require.Len(t, data, hIdentityFileLimit)
}

func TestH_ReadAsideKeepsMarkOfHungRead(t *testing.T) {
	release := map[string]chan struct{}{"a": make(chan struct{}), "b": make(chan struct{})}
	aStarted := make(chan struct{})
	var aStartedOnce sync.Once
	hReadIdentityFile = func(path string, _ int) ([]byte, error) {
		if path == "a" {
			aStartedOnce.Do(func() { close(aStarted) })
		}
		<-release[path]
		return []byte(path), nil
	}
	const key = "/proc/1\x00mnt:[1]"
	t.Cleanup(func() {
		for _, channel := range release {
			select {
			case <-channel:
			default:
				close(channel)
			}
		}
		require.Eventually(t, func() bool { return hIdentityPendingCount.Load() == 0 }, 2*time.Second, 10*time.Millisecond)
		hReadIdentityFile = hReadLimited
	})
	// a times out first and marks the key; b, started inside a's timeout, times out after it.
	aDone := make(chan error, 1)
	go func() {
		_, err := hReadAside(key, "a", 0)
		aDone <- err
	}()
	<-aStarted // a's read has started, so a has passed the pending check and its timer starts first
	time.Sleep(hIdentityReadTimeout / 4)
	_, err := hReadAside(key, "b", 0)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.ErrorIs(t, <-aDone, os.ErrDeadlineExceeded)
	_, pending := hIdentityPending.Load(key)
	require.True(t, pending)
	// b finishing must not clear the mark of a, which still hangs.
	close(release["b"])
	time.Sleep(50 * time.Millisecond)
	_, pending = hIdentityPending.Load(key)
	require.True(t, pending)
	_, err = hReadAside(key, "a", 0)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	close(release["a"])
	require.Eventually(t, func() bool {
		_, pending := hIdentityPending.Load(key)
		return !pending
	}, 2*time.Second, 10*time.Millisecond)
	data, err := hReadAside(key, "b", 0)
	require.NoError(t, err)
	require.Equal(t, []byte("b"), data)
}

// A package_name rule asks for the owner only, but on desktop Linux a Flatpak app id, matched as
// a package name, comes from the process paths.
func TestH_PackageNameRuleReadsProcessPaths(t *testing.T) {
	require.False(t, hNeedProcessPaths(FindLevelNone))
	require.True(t, hNeedProcessPaths(FindLevelPath))
	require.Equal(t, !C.IsAndroid, hNeedProcessPaths(FindLevelOwner))
}
