package log

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/byteformats"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

// zipsDone waits for the zip a rotation writes in the background.
func zipsDone() {
	rotationAccess.Lock()
	rotationAccess.Unlock() //nolint:staticcheck
}

func rotatedLogs(t *testing.T, path string) []string {
	t.Helper()
	zipsDone()
	var logs []string
	for _, name := range (&rotatingFile{path: path}).rotated(".zip") {
		archive, err := zip.OpenReader(name)
		require.NoError(t, err)
		require.Len(t, archive.File, 1)
		entry, err := archive.File[0].Open()
		require.NoError(t, err)
		content, err := io.ReadAll(entry)
		require.NoError(t, err)
		archive.Close()
		logs = append(logs, string(content))
	}
	return logs
}

func directorySize(t *testing.T, directory string) (size int64) {
	entries, err := os.ReadDir(directory)
	require.NoError(t, err)
	for _, entry := range entries {
		if info, err := entry.Info(); err == nil {
			size += info.Size()
		}
	}
	return
}

func TestH_EveryRunHasItsOwnLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "box.log")
	var options option.LogOptions
	require.NoError(t, json.Unmarshal([]byte(`{"level":"info","output":"`+filepath.ToSlash(path)+`","output_max_size":"10MB"}`), &options))
	for run := range 6 {
		factory, err := New(Options{Context: context.Background(), Options: options})
		require.NoError(t, err)
		require.NoError(t, factory.Start())
		factory.Logger().Info("run ", run)
		require.NoError(t, factory.Close())
	}
	logs := rotatedLogs(t, path)
	require.Len(t, logs, 3, "the last three runs before this one")
	for i, log := range logs {
		require.Contains(t, log, fmt.Sprint("run ", i+2))
		require.Equal(t, 1, strings.Count(log, "\n"))
	}
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(content), "run 5")
	entries, _ := os.ReadDir(filepath.Dir(path))
	require.Len(t, entries, 4, "nothing else is left")
}

func TestH_LogsNeverPassTheirSize(t *testing.T) {
	directory := t.TempDir()
	const maxSize = 1 << 20
	file, err := openRotatingFile(context.Background(), filepath.Join(directory, "box.log"), maxSize, 3)
	require.NoError(t, err)
	stop := make(chan struct{})
	var watcher sync.WaitGroup
	var largest int64
	watcher.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				largest = max(largest, directorySize(t, directory))
			}
		}
	})
	// random text hardly compresses, the worst case
	var writers sync.WaitGroup
	for writer := range 4 {
		writers.Go(func() {
			random := rand.New(rand.NewSource(int64(writer)))
			line := make([]byte, 1000)
			for range 2000 {
				random.Read(line)
				_, err := file.Write(append(bytes.ReplaceAll(line, []byte("\n"), nil), '\n'))
				if err != nil {
					t.Error(err)
				}
			}
		})
	}
	writers.Wait()
	zipsDone()
	close(stop)
	watcher.Wait()
	require.NoError(t, file.Close())
	require.LessOrEqual(t, largest, int64(maxSize))
	require.Greater(t, largest, int64(maxSize/4))
	_, err = file.Write([]byte("after close\n"))
	require.ErrorIs(t, err, os.ErrClosed)
}

func TestH_AHugeOldLogIsCutToItsEnd(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "box.log")
	require.NoError(t, os.WriteFile(path, []byte(strings.Repeat("an old line\n", 100000)+"the end\n"), 0o644))
	// a run that ended before its zip was written, and a file that is not a rotated log
	require.NoError(t, os.WriteFile(filepath.Join(directory, "box-2026-01-01T00-00-00-000.log"), []byte("left over\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(directory, "box-notes.log"), []byte("mine\n"), 0o644))

	file, err := openRotatingFile(context.Background(), path, 40000, 3)
	require.NoError(t, err)
	defer file.Close()
	logs := rotatedLogs(t, path)
	require.Len(t, logs, 2)
	require.Equal(t, "left over\n", logs[0])
	require.LessOrEqual(t, len(logs[1]), 10000)
	require.True(t, strings.HasPrefix(logs[1], "an old line\n"), "it begins at a whole line")
	require.True(t, strings.HasSuffix(logs[1], "the end\n"))
	require.FileExists(t, filepath.Join(directory, "box-notes.log"))
	require.NoFileExists(t, filepath.Join(directory, "box-2026-01-01T00-00-00-000.log"))
}

func TestH_OnlyWithTheOptionAndOnlyARegularFileIsRotated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "box.log")
	for range 2 {
		factory, err := New(Options{Context: context.Background(), Options: option.LogOptions{Output: path}})
		require.NoError(t, err)
		require.NoError(t, factory.Start())
		factory.Logger().Info("a line")
		require.NoError(t, factory.Close())
	}
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, 2, strings.Count(string(content), "a line"), "without output_max_size it is one file, as upstream")

	if _, err := os.Stat("/dev/null"); err == nil {
		size := new(byteformats.MemoryBytes)
		require.NoError(t, size.UnmarshalJSON([]byte(`"10MB"`)))
		factory, err := New(Options{Context: context.Background(), Options: option.LogOptions{Output: "/dev/null", OutputMaxSize: size}})
		require.NoError(t, err)
		require.NoError(t, factory.Start())
		factory.Logger().Info("a line")
		require.NoError(t, factory.Close())
		info, err := os.Stat("/dev/null")
		require.NoError(t, err)
		require.False(t, info.Mode().IsRegular())
	}
}

func TestH_RotatedNamesSortByAge(t *testing.T) {
	file := &rotatingFile{path: filepath.Join(t.TempDir(), "box.log")}
	now := time.Date(2026, 12, 22, 10, 35, 15, 0, time.UTC)
	first := file.rotatedPath(now)
	require.Equal(t, "box-2026-12-22T10-35-15-000.log", filepath.Base(first))
	require.NoError(t, os.WriteFile(first, nil, 0o644))
	require.Equal(t, "box-2026-12-22T10-35-15-001.log", filepath.Base(file.rotatedPath(now)))
}
