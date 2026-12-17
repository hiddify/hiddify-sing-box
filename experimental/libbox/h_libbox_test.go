package libbox

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func TestH_CreateZipArchive(t *testing.T) {
	t.Parallel()
	temp := t.TempDir()
	source := filepath.Join(temp, "report")
	hWriteTree(t, source, map[string]string{"a.txt": "alpha", "sub/b.log": "beta"})
	require.NoError(t, os.MkdirAll(filepath.Join(source, "empty"), 0o755))
	destination := filepath.Join(temp, "report.zip")
	require.NoError(t, CreateZipArchive(source, destination, false))

	reader, err := zip.OpenReader(destination)
	require.NoError(t, err)
	defer reader.Close()
	var names []string
	contents := make(map[string]string)
	for _, file := range reader.File {
		names = append(names, file.Name)
		if strings.HasSuffix(file.Name, "/") {
			continue
		}
		rc, err := file.Open()
		require.NoError(t, err)
		var buffer bytes.Buffer
		_, err = buffer.ReadFrom(rc)
		require.NoError(t, err)
		rc.Close()
		contents[file.Name] = buffer.String()
	}
	sort.Strings(names)
	require.Equal(t, []string{"report/a.txt", "report/empty/", "report/sub/", "report/sub/b.log"}, names)
	require.Equal(t, "alpha", contents["report/a.txt"])
	require.Equal(t, "beta", contents["report/sub/b.log"])

	require.ErrorIs(t, CreateZipArchive(filepath.Join(source, "a.txt"), filepath.Join(temp, "x.zip"), false), os.ErrInvalid)
	require.Error(t, CreateZipArchive(filepath.Join(temp, "missing"), filepath.Join(temp, "y.zip"), false))
}

// a report archive leaves out the configuration and connections, and scrubs its text
func TestH_CreateZipArchiveRemovesSensitiveData(t *testing.T) {
	t.Parallel()
	temp := t.TempDir()
	source := filepath.Join(temp, "report")
	hWriteTree(t, source, map[string]string{
		"configuration.json": `{"password": "hunter2"}`,
		"1.connections.json": `[{"destination": "secret.example:443"}]`,
		"go.log":             "dial 203.0.113.7:443 via vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.2.3.4:443?sni=x failed; token=abc123 user me@example.com at https://api.example.com/v1/reg?key=zz [2001:db8::1]:53",
		"metadata.json":      `{"coreVersion": "1.15"}`,
	})
	destination := filepath.Join(temp, "report.zip")
	require.NoError(t, CreateZipArchive(source, destination, true))
	reader, err := zip.OpenReader(destination)
	require.NoError(t, err)
	defer reader.Close()
	files := map[string]string{}
	for _, file := range reader.File {
		if file.FileInfo().IsDir() {
			continue
		}
		content, err := file.Open()
		require.NoError(t, err)
		data, err := io.ReadAll(content)
		content.Close()
		require.NoError(t, err)
		files[filepath.Base(file.Name)] = string(data)
	}
	require.NotContains(t, files, "configuration.json")
	require.NotContains(t, files, "1.connections.json")
	require.Equal(t, `{"coreVersion": "1.15"}`, files["metadata.json"])
	log := files["go.log"]
	for _, secret := range []string{"203.0.113.7", "1.2.3.4", "b831381d", "abc123", "me@example.com", "api.example.com", "zz", "2001:db8"} {
		require.NotContains(t, log, secret)
	}
	require.Contains(t, log, "failed")
}

func TestH_ContextHelpers(t *testing.T) {
	t.Parallel()
	require.Nil(t, WrapPlatformInterface(nil))
	//nolint:staticcheck
	ctx := FromContext(nil, nil)
	require.NotNil(t, ctx)
	require.NotNil(t, service.FromContext[adapter.InboundRegistry](ctx))
	require.NotNil(t, service.FromContext[adapter.OutboundRegistry](ctx))
	require.NotNil(t, service.FromContext[adapter.EndpointRegistry](ctx))

	type hKey struct{}
	parent := context.WithValue(context.Background(), hKey{}, "v")
	derived := FromContext(parent, nil)
	require.Equal(t, "v", derived.Value(hKey{}))
	require.NotNil(t, BaseContext(nil))
}

func TestH_CheckConfigOptionsNil(t *testing.T) {
	t.Parallel()
	require.ErrorIs(t, CheckConfigOptions(nil), os.ErrInvalid)
}

func TestH_PlatformInterfaceStub(t *testing.T) {
	t.Parallel()
	stub := (*platformInterfaceStub)(nil)
	require.Nil(t, stub.SystemCertificates())
	require.False(t, stub.UsePlatformShell())
	require.ErrorIs(t, stub.CheckPlatformShell(), os.ErrInvalid)
	_, err := stub.LookupUser("root")
	require.ErrorIs(t, err, os.ErrInvalid)
	require.False(t, stub.UsePlatformLocalDNSTransport())
	require.Nil(t, stub.LocalDNSTransport())
	monitor := &interfaceMonitorStub{}
	require.Nil(t, monitor.MyInterfaces())
	require.Empty(t, monitor.MyInterface())
}

func TestH_PlatformWrapperSystemCertificates(t *testing.T) {
	t.Parallel()
	wrapper := &platformInterfaceWrapper{iif: &hCertPlatform{certificates: []string{"a", "b"}}}
	require.Equal(t, []string{"a", "b"}, wrapper.SystemCertificates())
	require.Nil(t, (&platformInterfaceWrapper{iif: &hCertPlatform{}}).SystemCertificates())
}

type hCertPlatform struct {
	PlatformInterface
	certificates []string
}

func (p *hCertPlatform) SystemCertificates() []string {
	return p.certificates
}

func hWriteTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	}
}
