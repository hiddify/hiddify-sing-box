package log

import (
	"archive/zip"
	"bufio"
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing/service/filemanager"
)

// Log rotation (`output_max_size`): every run writes a file of its own. The file of the run before
// is zipped aside, box.log to box-2026-12-22T10-35-15-123.zip, and the newest `output_keep` zips
// stay. A run that fills its file is rotated the same way and goes on in a new one.

const (
	defaultOutputKeep = 3
	// The size is shared by the file in use, the one being zipped, its zip and the zips kept, so
	// that all of them together never pass it, not even during a rotation.
	rotationShares   = 4
	rotatedTimeStamp = "2006-01-02T15-04-05.000"
)

// rotationAccess is held from a rename to the end of its zip: a log that fills faster than it is
// zipped waits, and a run that starts while another one ends does not touch its files.
var rotationAccess sync.Mutex

type rotatingFile struct {
	ctx         context.Context
	path        string
	maxFileSize int64
	keep        int

	access sync.Mutex
	file   *os.File
	size   int64
}

// rotates tells whether path can be rotated: a device or a pipe cannot.
func rotates(ctx context.Context, path string) bool {
	info, err := os.Stat(filemanager.BasePath(ctx, path))
	return err != nil || info.Mode().IsRegular()
}

func openRotatingFile(ctx context.Context, path string, maxSize int64, keep int) (*rotatingFile, error) {
	// absolute: the process may change its directory while it logs
	path, err := filepath.Abs(filemanager.BasePath(ctx, path))
	if err != nil {
		return nil, err
	}
	if keep <= 0 {
		keep = defaultOutputKeep
	}
	file := &rotatingFile{ctx: ctx, path: path, maxFileSize: max(maxSize/rotationShares, 1), keep: keep}
	if err = file.rotate(); err != nil {
		return nil, err
	}
	return file, nil
}

func (f *rotatingFile) Write(line []byte) (int, error) {
	f.access.Lock()
	defer f.access.Unlock()
	if f.file == nil {
		return 0, os.ErrClosed
	}
	if f.size > 0 && f.size+int64(len(line)) > f.maxFileSize {
		if err := f.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := f.file.Write(line)
	f.size += int64(n)
	return n, err
}

func (f *rotatingFile) Close() error {
	f.access.Lock()
	defer f.access.Unlock()
	if f.file == nil {
		return nil
	}
	err := f.file.Close()
	f.file = nil
	return err
}

// rotate moves the file aside, opens a new one and zips the old one in the background.
func (f *rotatingFile) rotate() error {
	if f.file != nil {
		f.file.Close()
		f.file = nil
	}
	rotationAccess.Lock()
	flag := os.O_APPEND | os.O_CREATE | os.O_WRONLY
	if info, err := os.Stat(f.path); err == nil && info.Size() > 0 {
		// it cannot be moved while another process has it open (Windows): go on in it, and start
		// it over once it is full
		if os.Rename(f.path, f.rotatedPath(info.ModTime())) != nil && info.Size() >= f.maxFileSize {
			flag |= os.O_TRUNC
		}
	}
	go func() {
		defer rotationAccess.Unlock()
		f.zipRotated()
	}()
	file, err := filemanager.OpenFile(f.ctx, f.path, flag, 0o644)
	if err != nil {
		return err
	}
	f.file, f.size = file, 0
	if info, err := file.Stat(); err == nil {
		f.size = info.Size()
	}
	return nil
}

// rotatedPath is where the file last written at modified goes: named by that time, so that the
// names sort by age.
func (f *rotatingFile) rotatedPath(modified time.Time) string {
	extension := filepath.Ext(f.path)
	for ; ; modified = modified.Add(time.Millisecond) {
		base := strings.TrimSuffix(f.path, extension) + "-" +
			strings.ReplaceAll(modified.UTC().Format(rotatedTimeStamp), ".", "-")
		if !exists(base+extension) && !exists(base+".zip") {
			return base + extension
		}
	}
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// zipRotated zips the files moved aside, also one left by a process that ended before its zip was
// written, and removes the zips past the limits.
func (f *rotatingFile) zipRotated() {
	for _, path := range f.rotated(filepath.Ext(f.path)) {
		destination := strings.TrimSuffix(path, filepath.Ext(path)) + ".zip"
		partial := destination + ".tmp"
		if zipLog(path, partial, f.maxFileSize) == nil && os.Rename(partial, destination) == nil {
			filemanager.Chown(f.ctx, destination)
		}
		// also when it could not be zipped, as on a full disk: logs never pile up
		os.Remove(partial)
		os.Remove(path)
	}
	zips := f.rotated(".zip")
	slices.Reverse(zips)
	var total int64
	for i, path := range zips {
		if info, err := os.Stat(path); err == nil {
			total += info.Size()
		}
		if i > 0 && (i >= f.keep || total > f.maxFileSize) {
			os.Remove(path)
		}
	}
}

// rotated is the files this log was moved to that end in extension, oldest first.
func (f *rotatingFile) rotated(extension string) []string {
	directory := filepath.Dir(f.path)
	entries, _ := os.ReadDir(directory) // sorted by name
	stem := strings.TrimSuffix(filepath.Base(f.path), filepath.Ext(f.path))
	pattern := regexp.MustCompile("^" + regexp.QuoteMeta(stem) + `-\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d-\d{3}` + regexp.QuoteMeta(extension) + "$")
	var paths []string
	for _, entry := range entries {
		if pattern.MatchString(entry.Name()) {
			paths = append(paths, filepath.Join(directory, entry.Name()))
		}
	}
	return paths
}

// zipLog writes the last maxSize bytes of the log at source, from a whole line, as a zip.
func zipLog(source, destination string, maxSize int64) error {
	log, err := os.Open(source)
	if err != nil {
		return err
	}
	defer log.Close()
	info, err := log.Stat()
	if err != nil {
		return err
	}
	reader := bufio.NewReader(log)
	if info.Size() > maxSize { // a file from before it was rotated
		if _, err = log.Seek(-maxSize, io.SeekEnd); err != nil {
			return err
		}
		reader.ReadBytes('\n')
	}
	output, err := os.Create(destination)
	if err != nil {
		return err
	}
	defer output.Close()
	archive := zip.NewWriter(output)
	entry, err := archive.CreateHeader(&zip.FileHeader{
		Name:     filepath.Base(source),
		Method:   zip.Deflate,
		Modified: info.ModTime(),
	})
	if err != nil {
		return err
	}
	if _, err = io.Copy(entry, reader); err != nil {
		return err
	}
	if err = archive.Close(); err != nil {
		return err
	}
	return output.Close()
}
