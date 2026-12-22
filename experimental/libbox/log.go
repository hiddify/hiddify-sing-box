//go:build darwin || linux || windows

package libbox

import (
	"archive/zip"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"time"
)

type crashReportMetadata struct {
	reportMetadata
	CrashedAt       string `json:"crashedAt,omitempty"`
	SignalName      string `json:"signalName,omitempty"`
	SignalCode      string `json:"signalCode,omitempty"`
	ExceptionName   string `json:"exceptionName,omitempty"`
	ExceptionReason string `json:"exceptionReason,omitempty"`
}

func archiveCrashReport(path string, crashReportsDir string) {
	content, err := os.ReadFile(path)
	if err != nil || len(content) == 0 {
		return
	}

	info, _ := os.Stat(path)
	crashTime := time.Now().UTC()
	if info != nil {
		crashTime = info.ModTime().UTC()
	}

	initReportDir(crashReportsDir)
	destPath, err := nextAvailableReportPath(crashReportsDir, crashTime)
	if err != nil {
		return
	}
	initReportDir(destPath)

	content = content[:min(len(content), maxCrashLogSize)] //H
	writeReportFile(destPath, "go.log", content)
	metadata := crashReportMetadata{
		reportMetadata: baseReportMetadata(),
		CrashedAt:      crashTime.Format(time.RFC3339),
	}
	platformSnapshot := readPlatformSnapshot()
	if platformSnapshot != nil {
		metadata.Platform = platformSnapshot
	}
	writeReportMetadata(destPath, metadata)
	os.Remove(path)
	pruneReports(crashReportsDir) //H
}

const configSnapshotFileName = "configuration.json"

func configSnapshotPath() string {
	return filepath.Join(sBasePath, configSnapshotFileName)
}

// H: the configuration holds the servers' addresses, keys and passwords, and reports are made to
// be shared, so it is neither kept for them nor copied into them; an old copy is removed
func saveConfigSnapshot(configContent string) {
	os.Remove(configSnapshotPath()) //H
}

func RedirectStderr(path string) error {
	return redirectStderr(path)
}

func redirectStderr(path string) error {
	crashReportsDir := filepath.Join(sWorkingPath, crashReportsDirectoryName) //H
	archiveCrashReport(path, crashReportsDir)
	archiveCrashReport(path+".old", crashReportsDir)
	pruneAllReports() //H

	outputFile, err := os.Create(path)
	if err != nil {
		return err
	}
	if runtime.GOOS != "android" && runtime.GOOS != "windows" {
		err = outputFile.Chown(sUserID, sGroupID)
		if err != nil {
			outputFile.Close()
			os.Remove(outputFile.Name())
			return err
		}
	}

	err = debug.SetCrashOutput(outputFile, debug.CrashOptions{})
	if err != nil {
		outputFile.Close()
		os.Remove(outputFile.Name())
		return err
	}
	_ = outputFile.Close()
	return nil
}

// CreateZipArchive zips sourcePath into destinationPath. The archive is not encrypted: encrypt is
// kept for callers and ignored. The configuration and open connections are left out, and text
// files are scrubbed of addresses, links, user IDs and secrets (h_report_sanitize.go). //H
func CreateZipArchive(sourcePath string, destinationPath string, encrypt bool) error {
	sourceInfo, err := os.Stat(sourcePath)
	if err != nil {
		return err
	}
	if !sourceInfo.IsDir() {
		return os.ErrInvalid
	}

	destinationFile, err := os.Create(destinationPath)
	if err != nil {
		return err
	}
	defer func() {
		_ = destinationFile.Close()
	}()

	return writeZipArchive(os.DirFS(sourcePath), filepath.Base(sourcePath), destinationFile, encrypt, nil)
}

func writeZipArchive(source fs.FS, rootName string, output io.Writer, encrypt bool, include func(string) bool) error {
	// H: reports are not encrypted to the upstream key (encrypt is ignored), see h_report_sanitize.go
	archiveWriter := output

	zipWriter := zip.NewWriter(archiveWriter)

	err := fs.WalkDir(source, ".", func(relativePath string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if relativePath == "." {
			return nil
		}
		if include != nil && !include(relativePath) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return os.ErrInvalid
		}
		archivePath := filepath.ToSlash(filepath.Join(rootName, relativePath))
		if d.IsDir() {
			_, err = zipWriter.Create(archivePath + "/")
			return err
		}

		if sensitiveReportFile(d.Name()) { //H
			return nil //H
		} //H
		fileInfo, err := d.Info()
		if err != nil {
			return err
		}
		header, err := zip.FileInfoHeader(fileInfo)
		if err != nil {
			return err
		}
		header.Name = archivePath
		header.Method = zip.Deflate

		writer, err := zipWriter.CreateHeader(header)
		if err != nil {
			return err
		}

		if textReportFile(d.Name()) { //H
			content, err := fs.ReadFile(source, relativePath) //H
			if err != nil {                                   //H
				return err //H
			} //H
			_, err = writer.Write(sanitizeReportText(content)) //H
			return err                                         //H
		} //H
		sourceFile, err := source.Open(relativePath)
		if err != nil {
			return err
		}

		_, err = io.Copy(writer, sourceFile)
		closeErr := sourceFile.Close()
		if err != nil {
			return err
		}
		return closeErr
	})
	if err != nil {
		_ = zipWriter.Close()
		return err
	}

	return zipWriter.Close()
}
