package common

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service/filemanager"
)

// credentials_path names a file that sing-box reads and writes by itself, and a config may come
// from a subscription. So it is a name and not a path: the file is always in CredentialsDirectory,
// and what is not a plain name is refused when the config is loaded.

const (
	// CredentialsDirectory holds the files, in the working directory of sing-box.
	CredentialsDirectory = "data/call"

	maxCredentialsSize = 64 << 10
	maxCredentialsName = 128
)

// CheckCredentialsName refuses a credentials_path that is not the name of a file. The rule is the
// same on every system, so a config does not work on one and reach elsewhere on another.
func CheckCredentialsName(name string) error {
	if name == "" {
		return nil
	}
	if len(name) > maxCredentialsName || strings.HasPrefix(name, ".") || !filepath.IsLocal(name) ||
		strings.ContainsFunc(name, func(r rune) bool { return r < ' ' || strings.ContainsRune(`/\:*?"<>|`, r) }) {
		return E.New("call: credentials_path must be a file name without folders, the file is kept in ", CredentialsDirectory)
	}
	return nil
}

// Credential is an entry of a credentials file, which has the form of the cookies option.
type Credential struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// CredentialsFile is the file named by credentials_path. Its content is never part of an error.
type CredentialsFile struct {
	ctx  context.Context
	name string
}

func NewCredentialsFile(ctx context.Context, name string) (*CredentialsFile, error) {
	if name == "" {
		return nil, E.New("call: empty credentials_path")
	}
	if err := CheckCredentialsName(name); err != nil {
		return nil, err
	}
	return &CredentialsFile{ctx: ctx, name: name}, nil
}

// Load returns the entries, none when there is no file yet.
func (f *CredentialsFile) Load() ([]Credential, error) {
	root, err := filemanager.OpenRoot(f.ctx, CredentialsDirectory)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, E.Cause(err, "call: open ", CredentialsDirectory)
	}
	defer root.Close()
	// a link out of the folder is refused by root; what is no regular file could block the open
	info, err := root.Stat(f.name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, E.Cause(err, "call: read credentials_path")
	}
	if !info.Mode().IsRegular() || info.Size() > maxCredentialsSize {
		return nil, E.New("call: credentials_path is not a credentials file")
	}
	if info.Mode().Perm()&0o077 != 0 { // put there by hand
		_ = root.Chmod(f.name, 0o600)
	}
	file, err := root.OpenFile(f.name, os.O_RDONLY, 0)
	if err != nil {
		return nil, E.Cause(err, "call: read credentials_path")
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, maxCredentialsSize))
	if err != nil {
		return nil, E.Cause(err, "call: read credentials_path")
	}
	var entries []Credential
	if json.Unmarshal(content, &entries) != nil { // its error can quote the content
		return nil, E.New("call: credentials_path is not a credentials file")
	}
	return entries, nil
}

// Save replaces the file. Only its owner can read it, and a write that is cut leaves the old one.
func (f *CredentialsFile) Save(entries []Credential) error {
	content, err := json.Marshal(entries)
	if err != nil {
		return E.New("call: encode credentials")
	}
	if err = filemanager.MkdirAll(f.ctx, CredentialsDirectory, 0o700); err != nil {
		return E.Cause(err, "call: create ", CredentialsDirectory)
	}
	root, err := filemanager.OpenRoot(f.ctx, CredentialsDirectory)
	if err != nil {
		return E.Cause(err, "call: open ", CredentialsDirectory)
	}
	defer root.Close()
	temporary := "." + f.name + "." + rand.Text()
	file, err := root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return E.Cause(err, "call: write credentials_path")
	}
	_, err = file.Write(content)
	if err == nil {
		err = file.Sync()
	}
	err = errors.Join(err, file.Close())
	if err == nil {
		err = root.Rename(temporary, f.name)
	}
	if err != nil {
		_ = root.Remove(temporary)
		return E.Cause(err, "call: write credentials_path")
	}
	return nil
}
