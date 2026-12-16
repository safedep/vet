package scalibr

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestExtractFileReleasesTheFolder guards the folder of the base files of
// a pull request scan. Windows refuses to remove a folder that a handle
// holds, so ExtractFile must close its handle on the folder. Linux shows
// the handle in /proc/self/fd.
func TestExtractFileReleasesTheFolder(t *testing.T) {
	exs, err := SourceExtractors()
	require.NoError(t, err)
	dir := t.TempDir()
	lock, err := os.ReadFile(filepath.Join("testdata", "npm", "package-lock.json"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package-lock.json"), lock, 0o600))

	ms, errs := ExtractFile(context.Background(), File{Root: dir, Path: "package-lock.json"}, exs)
	require.Empty(t, errs)
	require.NotEmpty(t, ms)
	assert.Zero(t, handlesOn(t, dir), "ExtractFile leaves no handle on the folder")
}

// TestFileSystemRelease guards the clone of a git URL, which the artifact
// removes after the scan: release closes the handle on the folder.
func TestFileSystemRelease(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n"), 0o600))
	fsys, release, err := FileSystem(dir, nil)
	require.NoError(t, err)
	_, err = fsys.Stat("go.mod")
	require.NoError(t, err)
	require.Equal(t, 1, handlesOn(t, dir), "the file system holds the folder")
	require.NoError(t, release())
	assert.Zero(t, handlesOn(t, dir))
}

func handlesOn(t *testing.T, dir string) int {
	t.Helper()
	// /proc/self/fd gives the resolved path. t.TempDir keeps a link in TMPDIR.
	dir, err := filepath.EvalSymlinks(dir)
	require.NoError(t, err)
	entries, err := os.ReadDir("/proc/self/fd")
	require.NoError(t, err)
	n := 0
	for _, e := range entries {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
		if err == nil && target == dir {
			n++
		}
	}
	return n
}
