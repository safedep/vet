package acceptance

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSandboxPathLeavesOutTheHostFolders keeps a folder of the host that
// holds node off the PATH of a script, so an endpoint audit reads no global
// npm of the host.
func TestSandboxPathLeavesOutTheHostFolders(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows keeps the host PATH")
	}
	host := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(host, "node"), []byte("#!/bin/sh\n"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(host, "git"), []byte("#!/bin/sh\n"), 0o755))
	t.Setenv("PATH", host)
	bin, tools := t.TempDir(), t.TempDir()

	path, err := SandboxPath(bin, tools, host)
	require.NoError(t, err)
	dirs := strings.Split(path, string(os.PathListSeparator))
	assert.Equal(t, []string{bin, tools, "/usr/bin", "/bin", "/usr/sbin", "/sbin"}, dirs, "vet runs ioreg from /usr/sbin to name a macOS endpoint")
	target, err := os.Readlink(filepath.Join(tools, "git"))
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(host, "git"), target, "a script runs the git of the host")
	assert.NoFileExists(t, filepath.Join(tools, "node"))
}
