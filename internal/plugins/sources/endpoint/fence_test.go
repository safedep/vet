package endpoint

import (
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLimitedFileStopsAFileThatGrows returns an error for a read past the
// cap of a file that grows after the open, and no part of the file with no
// error.
func TestLimitedFileStopsAFileThatGrows(t *testing.T) {
	cases := []struct {
		name string
		read func(f io.Reader) (int, error)
		want int
	}{
		{"Read", func(f io.Reader) (int, error) {
			data, err := io.ReadAll(f)
			return len(data), err
		}, 10},
		{"ReadAt", func(f io.Reader) (int, error) {
			return f.(io.ReaderAt).ReadAt(make([]byte, 64), 0)
		}, 10},
		{"ReadAt past the cap", func(f io.Reader) (int, error) {
			return f.(io.ReaderAt).ReadAt(make([]byte, 4), 12)
		}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "METADATA")
			write(t, path, "Name: x\n")
			f, err := folderFS(dir).withLimit(10).Open("METADATA")
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, f.Close()) })
			_, ok := f.(io.ReaderAt)
			require.True(t, ok, "the extractors read a binary or a zip with io.ReaderAt")
			_, ok = f.(io.Seeker)
			require.True(t, ok)

			grow, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
			require.NoError(t, err)
			_, err = grow.WriteString("Version: 1.0.0\n")
			require.NoError(t, err)
			require.NoError(t, grow.Close())

			n, err := tc.read(f)
			assert.ErrorContains(t, err, "more than 10 bytes")
			assert.Equal(t, tc.want, n, "the file gives no byte past the cap")
		})
	}
}

// TestLimitedFileReadsPastTheEndOfAFileThatFits gives io.EOF for a read
// past the end of a file that fits the cap, as os.File does, and an error
// for a negative offset.
func TestLimitedFileReadsPastTheEndOfAFileThatFits(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "METADATA"), "0123456789")
	f, err := folderFS(dir).withLimit(10).Open("METADATA")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, f.Close()) })
	r := f.(io.ReaderAt)
	n, err := r.ReadAt(make([]byte, 1), 11)
	assert.Equal(t, 0, n)
	assert.ErrorIs(t, err, io.EOF)
	_, err = f.(io.Seeker).Seek(11, io.SeekStart)
	require.NoError(t, err)
	n, err = f.Read(make([]byte, 1))
	assert.Equal(t, 0, n)
	assert.ErrorIs(t, err, io.EOF)
	_, err = r.ReadAt(make([]byte, 1), math.MinInt64)
	assert.ErrorContains(t, err, "negative offset")
}

func TestLimitedFileReadsAFileUnderTheCap(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "METADATA"), "Name: x\n")
	f, err := folderFS(dir).withLimit(8).Open("METADATA")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, f.Close()) })
	data, err := io.ReadAll(f)
	require.NoError(t, err)
	assert.Equal(t, "Name: x\n", string(data))
	buf := make([]byte, 16)
	n, err := f.(io.ReaderAt).ReadAt(buf, 2)
	assert.Equal(t, 6, n)
	assert.ErrorIs(t, err, io.EOF)
}

// TestEndpointFSMatchesNamesByOneRule fences a name that bind finds under the
// home of another user. On Windows a name matches with no regard to case,
// so pick and bind both fold the case there.
func TestEndpointFSMatchesNamesByOneRule(t *testing.T) {
	for _, fold := range []bool{false, true} {
		t.Run(fmt.Sprintf("fold case %v", fold), func(t *testing.T) {
			old := foldCase
			foldCase = fold
			t.Cleanup(func() { foldCase = old })
			root := t.TempDir()
			alice := filepath.Join(root, "Users", "Alice")
			write(t, filepath.Join(alice, "proj", "a.json"), "{}")
			e := endpointFS{plain: folderFS(root), fences: []fenceDir{{prefix: "Users/Alice", fs: fencedFS(alice), folder: homeFence(alice)}}}

			_, rest := e.pick("Users/Alice/proj/a.json")
			assert.Equal(t, "proj/a.json", rest)
			_, rest = e.pick("Users/Alice")
			assert.Equal(t, ".", rest)
			_, rest = e.pick("Users/Alicex/a.json")
			assert.Equal(t, "Users/Alicex/a.json", rest, "a prefix matches whole folders only")

			_, rest = e.pick("users/alice/proj/a.json")
			if fold {
				assert.Equal(t, "proj/a.json", rest, "the fence of the home takes a name in another case")
			} else {
				assert.Equal(t, "users/alice/proj/a.json", rest, "a name in another case is another folder")
			}
			require.NoError(t, e.bind(root, filepath.Join(root, "users", "alice", "proj"), filepath.Join(alice, "proj")))
			_, rest = e.pick("users/alice/proj/a.json")
			assert.NotEqual(t, "users/alice/proj/a.json", rest, "a fence holds each name that bind binds")
		})
	}
}

// TestEndpointFSCapsAPackageJSON caps a package.json at the open, as the
// reader of the global npm folders does. The other files keep no cap.
func TestEndpointFSCapsAPackageJSON(t *testing.T) {
	root := t.TempDir()
	alice := filepath.Join(root, "alice")
	large := strings.Repeat("x", maxConfigFile+1)
	for _, dir := range []string{root, alice} {
		write(t, filepath.Join(dir, "node_modules", "x", "package.json"), large)
		write(t, filepath.Join(dir, "node_modules", "x", "index.js"), large)
	}
	e := endpointFS{plain: folderFS(root), fences: []fenceDir{{prefix: "alice", fs: fencedFS(alice), folder: homeFence(alice)}}}
	for _, dir := range []string{"", "alice/"} {
		_, err := e.Open(dir + "node_modules/x/package.json")
		assert.ErrorContains(t, err, "more than 1048576 bytes", "%s", dir)
		data, err := fs.ReadFile(e, dir+"node_modules/x/index.js")
		require.NoError(t, err)
		assert.Len(t, data, maxConfigFile+1)
	}

	small := filepath.Join(root, "small", "package.json")
	write(t, small, "{}")
	f, err := e.Open("small/package.json")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, f.Close()) })
	require.NoError(t, os.WriteFile(small, []byte(large), 0o600))
	_, err = io.ReadAll(f)
	assert.ErrorContains(t, err, "more than 1048576 bytes", "a file that grows after the open gets the cap")
}

// TestOpenUnderRefusesALink opens a folder under an anchor through real
// folders only. A link in the path, such as one that a user puts in place
// of a folder, gives an error.
func TestOpenUnderRefusesALink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test makes symbolic links")
	}
	base := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(base, "a", "b"), 0o700))
	require.NoError(t, os.MkdirAll(filepath.Join(base, "c", "b"), 0o700))
	require.NoError(t, os.Symlink("c", filepath.Join(base, "link")))
	cases := []struct {
		name string
		rel  string
		ok   bool
	}{
		{"real folders", "a/b", true},
		{"the anchor", ".", true},
		{"a link to a folder in the anchor", "link/b", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, err := openUnder(base, tc.rel)
			if !tc.ok {
				assert.ErrorIs(t, err, errMoved)
				return
			}
			require.NoError(t, err)
			assert.NoError(t, r.Close())
		})
	}
}
