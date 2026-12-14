package manifestmode

import (
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLocked(t *testing.T) {
	fsys := fstest.MapFS{
		"Cargo.lock":                     {},
		"crates/core/Cargo.toml":         {},
		"apps/web/package-lock.json":     {},
		"apps/web/package.json":          {},
		"apps/api/package.json":          {},
		"home/Cargo.lock":                {},
		"home/code/repo/.git/HEAD":       {},
		"home/code/repo/Cargo.toml":      {},
		"home/code/repo/crates/a/x.toml": {},
		"home/code/ws/.git/HEAD":         {},
		"home/code/ws/Cargo.lock":        {},
		"home/code/ws/crates/b/x.toml":   {},
		"home/code/wt/.git":              {Data: []byte("gitdir: /elsewhere\n")},
		"home/code/wt/Cargo.toml":        {},
		"home/code/plain/Cargo.toml":     {},
	}
	cases := []struct {
		dir   string
		names []string
		want  bool
	}{
		{"crates/core", []string{"Cargo.lock"}, true},
		{".", []string{"Cargo.lock"}, true},
		{"apps/web", []string{"package-lock.json"}, true},
		{"apps/api", []string{"package-lock.json"}, false},
		{"apps/api", []string{"yarn.lock"}, false},
		{"home/code/repo", []string{"Cargo.lock"}, false},
		{"home/code/repo/crates/a", []string{"Cargo.lock"}, false},
		{"home/code/ws/crates/b", []string{"Cargo.lock"}, true},
		{"home/code/wt", []string{"Cargo.lock"}, false},
		{"home/code/plain", []string{"Cargo.lock"}, true},
	}
	for _, tc := range cases {
		got, err := Locked(fsys, tc.dir, tc.names)
		require.NoError(t, err)
		assert.Equal(t, tc.want, got, tc.dir)
	}
}
