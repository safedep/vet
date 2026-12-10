package endpoint

import (
	"io"
	"math"
	"os"
	"path/filepath"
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
