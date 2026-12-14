package inventory

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestFilesInRefusesAPathOutOfTheFolder reads each path under the folder
// through the file system, and refuses a path out of it, such as one that
// a config of another user names.
func TestFilesInRefusesAPathOutOfTheFolder(t *testing.T) {
	base := t.TempDir()
	home, other := filepath.Join(base, "alice"), filepath.Join(base, "root")
	for _, p := range []string{filepath.Join(home, "a", "f.json"), filepath.Join(other, "f.json")} {
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o700))
		require.NoError(t, os.WriteFile(p, []byte("x"), 0o600))
	}
	files := FilesIn(home, os.DirFS(home))
	cases := []struct {
		name string
		path string
		ok   bool
	}{
		{"a file in the folder", filepath.Join(home, "a", "f.json"), true},
		{"the folder", home, true},
		{"a file out of the folder", filepath.Join(other, "f.json"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := files.Stat(tc.path)
			if tc.ok {
				assert.NoError(t, err)
				return
			}
			assert.ErrorIs(t, err, fs.ErrPermission)
			_, err = files.ReadFile(tc.path)
			assert.ErrorIs(t, err, fs.ErrPermission)
			_, err = Files{}.ReadFile(tc.path)
			assert.NoError(t, err, "the zero value reads each path")
		})
	}
}

// TestFilesGlobTakesTheFolderAsAPlainName matches a pattern under a folder
// whose name holds a glob character, with the zero value and with FilesIn.
func TestFilesGlobTakesTheFolderAsAPlainName(t *testing.T) {
	home := filepath.Join(t.TempDir(), "a[b]")
	require.NoError(t, os.MkdirAll(filepath.Join(home, "skills", "x"), 0o700))
	for _, files := range []Files{{}, FilesIn(home, os.DirFS(home))} {
		got, err := files.Glob(home, "skills/*")
		require.NoError(t, err)
		assert.Equal(t, []string{filepath.Join(home, "skills", "x")}, got)
	}
}
