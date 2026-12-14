//go:build !windows

package endpoint

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRootOnly trusts a path only when no user but root can change a
// folder that the path or its links pass through.
func TestRootOnly(t *testing.T) {
	// A test can run as root with a TMPDIR of root. The fixture folder then
	// gets the write bit of each user, so the negative cases always check a
	// folder that a user can change.
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o777))
	require.NoError(t, os.Symlink(string(filepath.Separator), filepath.Join(dir, "root")))
	cases := []struct {
		name string
		path string
		want bool
	}{
		{"the root of the file system", string(filepath.Separator), true},
		{"a temporary folder", dir, false},
		{"a link to the root in a folder that a user can change", filepath.Join(dir, "root"), false},
		{"a relative path", "usr", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, rootOnly(tc.path))
		})
	}
}

// TestResolveFollowsALinkBeforeDotDot resolves ".." after a link from the
// target of the link, as the kernel does, and checks each folder on that
// way. A path that names the same folders in its text gives another path.
func TestResolveFollowsALinkBeforeDotDot(t *testing.T) {
	base := realPath(t.TempDir())
	user := filepath.Join(base, "home", "app")
	for _, dir := range []string{"A/B", "home/app/d", "home/app/B", "X/lib/node", "X/bin"} {
		require.NoError(t, os.MkdirAll(filepath.Join(base, filepath.FromSlash(dir)), 0o700))
	}
	require.NoError(t, os.Symlink(filepath.Join(user, "d"), filepath.Join(base, "A", "S")))
	require.NoError(t, os.Symlink(filepath.FromSlash("S/../B"), filepath.Join(base, "A", "L")))
	require.NoError(t, os.Symlink(filepath.Join("..", "lib", "node"), filepath.Join(base, "X", "bin", "node")))
	all := func(string, fs.FileInfo) bool { return true }
	notUser := func(dir string, _ fs.FileInfo) bool {
		_, in := relUnder(user, dir)
		return !in
	}
	cases := []struct {
		name    string
		path    string
		trusted func(string, fs.FileInfo) bool
		want    string
		ok      bool
	}{
		{"dot dot after a link", "A/L", all, "home/app/B", true},
		{"dot dot after a link into a folder of a user", "A/L", notUser, "", false},
		{"a safe relative link", "X/bin/node", notUser, "X/lib/node", true},
		{"dot dot in the path after a link", "A/S/../B", notUser, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The raw path keeps its "..", as filepath.Join would not.
			got, ok := resolve(base+string(filepath.Separator)+filepath.FromSlash(tc.path), tc.trusted)
			require.Equal(t, tc.ok, ok)
			if tc.ok {
				assert.Equal(t, filepath.Join(base, filepath.FromSlash(tc.want)), got)
			}
		})
	}
}
