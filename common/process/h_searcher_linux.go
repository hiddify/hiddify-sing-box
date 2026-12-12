//go:build linux

package process

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	C "github.com/sagernet/sing-box/constant"
)

// hFlatpakPrefix marks a Flatpak app id among a process's paths; FindProcessInfo moves it to the package names.
// A real path is absolute, so it never starts with it.
const hFlatpakPrefix = "flatpak:"

const (
	// hIdentityFileLimit bounds what is read from a process's environment or its .flatpak-info.
	hIdentityFileLimit = 1 << 20
	// hIdentityReadTimeout bounds the read of a sandbox's .flatpak-info or an AppImage's environment. The
	// sandbox's file system belongs to the sandbox, and an AppImage runs from a FUSE mount: a FUSE mount could
	// hold the read forever (reading environ waits for the process's memory map), and the process lookup of
	// every connection waits for it.
	hIdentityReadTimeout = 200 * time.Millisecond
	// hIdentityMaxPending is how many reads that outlived their timeout may still be waiting.
	hIdentityMaxPending = 16
)

var (
	hIdentityPending      sync.Map // read key → the token of the read that outlived its timeout
	hIdentityPendingCount atomic.Int32
	hReadIdentityFile     = hReadLimited // a test replaces it with a read that hangs
	hSelfMountNamespace   = sync.OnceValue(func() string {
		namespace, _ := os.Readlink("/proc/self/ns/mnt")
		return namespace
	})
)

// hSplitProcessPaths moves the Flatpak app ids among the paths of a process to its package names, where the
// package_name and package_name_regex rules match them.
func hSplitProcessPaths(identities []string) (processPaths, packageNames []string) {
	for _, identity := range identities {
		if appID, isFlatpak := strings.CutPrefix(identity, hFlatpakPrefix); isFlatpak {
			packageNames = append(packageNames, appID)
		} else {
			processPaths = append(processPaths, identity)
		}
	}
	return
}

// hProcessIdentities is the program's path plus what names its app on desktop Linux. An AppImage runs from a new
// .mount_* folder every launch, so its .AppImage file (the APPIMAGE variable) is added as a path. A Flatpak runs in
// a sandbox where every app's program is /app/..., so its app id (from .flatpak-info) is added.
func hProcessIdentities(processPath, exePath string) []string {
	identities := []string{exePath}
	if C.IsAndroid {
		return identities
	}
	if hInAppImageMount(exePath) {
		// The program is in the key: a new process that reuses the pid runs from another mount.
		if environ, err := hReadAside(processPath+"\x00"+exePath, filepath.Join(processPath, "environ"), 0); err == nil {
			if appImage := hAppImageFile(environ, exePath); appImage != "" {
				identities = append(identities, appImage)
			}
		}
	}
	if appID := hFlatpakAppID(processPath); appID != "" {
		identities = append(identities, hFlatpakPrefix+appID)
	}
	return identities
}

// hInAppImageMount tells whether the program runs from an AppImage's mount, $TMPDIR/.mount_<random>.
func hInAppImageMount(exePath string) bool {
	return strings.Contains(exePath, "/.mount_")
}

// hAppImageFile is the .AppImage file a program in its mount was started from: APPIMAGE, set by the AppImage
// runtime. A program started by an AppImage app inherits the variable, so the program must be inside the
// mount the runtime named in APPDIR, when it names one.
func hAppImageFile(environ []byte, exePath string) string {
	var appImage, appDir string
	for _, variable := range bytes.Split(environ, []byte{0}) {
		if value, found := bytes.CutPrefix(variable, []byte("APPIMAGE=")); found {
			appImage = string(value)
		} else if value, found := bytes.CutPrefix(variable, []byte("APPDIR=")); found {
			appDir = string(value)
		}
	}
	if !filepath.IsAbs(appImage) {
		return ""
	}
	if appDir != "" && !strings.HasPrefix(exePath, strings.TrimSuffix(appDir, "/")+"/") {
		return ""
	}
	return filepath.Clean(appImage)
}

// hFlatpakAppID is the app id of a process in a Flatpak sandbox, or "". Only a process in another mount namespace
// can be in one, so the host's processes cost a readlink. The read of .flatpak-info runs aside with a timeout,
// because the sandbox's file system is the sandbox's: see hIdentityReadTimeout.
func hFlatpakAppID(processPath string) string {
	namespace, err := os.Readlink(filepath.Join(processPath, "ns", "mnt"))
	if err != nil || namespace == hSelfMountNamespace() {
		return ""
	}
	// The namespace is in the key: a new process that reuses the pid of one whose read still hangs has its own.
	info, err := hReadAside(processPath+"\x00"+namespace, filepath.Join(processPath, "root", ".flatpak-info"), syscall.O_NOFOLLOW)
	if err != nil {
		return ""
	}
	return hParseFlatpakInfo(info)
}

// hReadAside is hReadLimited run aside with hIdentityReadTimeout. A read that outlives it is left to finish on
// its own, and key is not read again until it does. Only the read that marked key pending clears the mark.
func hReadAside(key, path string, flags int) ([]byte, error) {
	if _, pending := hIdentityPending.Load(key); pending {
		return nil, os.ErrDeadlineExceeded
	}
	if hIdentityPendingCount.Load() >= hIdentityMaxPending {
		return nil, os.ErrDeadlineExceeded
	}
	type readResult struct {
		data []byte
		err  error
	}
	token := new(byte) // unique to this read
	result := make(chan readResult, 1)
	go func() {
		data, err := hReadIdentityFile(path, flags)
		result <- readResult{data, err}
		if hIdentityPending.CompareAndDelete(key, token) {
			hIdentityPendingCount.Add(-1)
		}
	}()
	timer := time.NewTimer(hIdentityReadTimeout)
	defer timer.Stop()
	select {
	case read := <-result:
		return read.data, read.err
	case <-timer.C:
		if _, loaded := hIdentityPending.LoadOrStore(key, token); !loaded {
			hIdentityPendingCount.Add(1)
		}
		select {
		case read := <-result: // finished meanwhile
			if hIdentityPending.CompareAndDelete(key, token) {
				hIdentityPendingCount.Add(-1)
			}
			return read.data, read.err
		default:
			return nil, os.ErrDeadlineExceeded
		}
	}
}

// hParseFlatpakInfo reads name= of the [Application] group of a .flatpak-info file.
func hParseFlatpakInfo(info []byte) string {
	inApplication := false
	for _, line := range strings.Split(string(info), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			inApplication = line == "[Application]"
		} else if key, appID, found := strings.Cut(line, "="); found && inApplication && strings.TrimSpace(key) == "name" {
			return strings.TrimSpace(appID)
		}
	}
	return ""
}

// hReadLimited reads a regular file of at most hIdentityFileLimit bytes. It never waits on a FIFO and never
// reads a device: the path may be inside a root a local user made.
func hReadLimited(path string, flags int) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY|flags, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	return io.ReadAll(io.LimitReader(file, hIdentityFileLimit))
}

// hNeedProcessPaths says whether a lookup at level reads the process paths. On desktop Linux a Flatpak app id is
// found with the process paths and is matched as a package name (hSplitProcessPaths), so a package_name rule,
// which needs only FindLevelOwner, needs the paths too. On Android the package names come from the package
// manager instead.
func hNeedProcessPaths(level FindLevel) bool {
	return level >= FindLevelPath || !C.IsAndroid && level >= FindLevelOwner
}
