//go:build !windows

package endpoint

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRootOnly trusts a path only when no user but root can change a
// folder that the path or its links pass through.
func TestRootOnly(t *testing.T) {
	dir := t.TempDir()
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
