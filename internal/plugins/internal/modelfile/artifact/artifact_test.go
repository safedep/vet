package artifact

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func safetensorsHead(n uint64) []byte {
	return append(binary.LittleEndian.AppendUint64(nil, n), []byte(`{"a":{}}`)...)
}

func TestClassify(t *testing.T) {
	cases := []struct {
		name string
		head []byte
		path string
		want Class
	}{
		{"gguf", []byte("GGUF\x03\x00\x00\x00"), "m/q4.gguf", Class{Kind: Weights, Format: FormatGGUF, Named: FormatGGUF}},
		{"torch zip", []byte("PK\x03\x04"), "pytorch_model.bin", Class{Kind: Weights, Format: FormatZip, Named: FormatPyTorch}},
		{"legacy torch", []byte{0x80, 0x02, 0x8a}, "model.pt", Class{Kind: Weights, Format: FormatPickle, Named: FormatPyTorch}},
		{"pickle of protocol 0 has no magic", []byte("(dp0\n"), "vocab.pkl", Class{Kind: Weights, Format: FormatPickle, Named: FormatPickle}},
		{"safetensors", safetensorsHead(8), "model.safetensors", Class{Kind: Weights, Format: FormatSafetensors, Named: FormatSafetensors}},
		{"safetensors header length over the limit", safetensorsHead(1 << 40), "data", Class{}},
		{"xz wrapper of a joblib file", []byte("\xfd7zXZ\x00\x00"), "model.joblib", Class{Kind: Weights, Format: FormatXZ, Named: FormatPickle}},
		{"7z with a gguf name", []byte("7z\xbc\xaf\x27\x1c\x00"), "model.gguf", Class{Kind: Weights, Format: Format7z, Named: FormatGGUF}},
		{"gguf with no model name", []byte("GGUF"), "blobs/sha256-1", Class{Kind: Weights, Format: FormatGGUF}},
		{"bzip2 with no model name", []byte("BZh9"), "data", Class{Kind: Container, Format: FormatBzip2}},
		{"numpy array", []byte("\x93NUMPY\x01\x00"), "a.npy", Class{Kind: Weights, Format: FormatNumpy, Named: FormatNumpy}},
		{"npz", []byte("PK\x03\x04"), "arrays.npz", Class{Kind: Weights, Format: FormatZip, Named: FormatZip}},
		{"gzip", []byte("\x1f\x8b\x08"), "model.pkl", Class{Kind: Weights, Format: FormatGzip, Named: FormatPickle}},
		{"tokenizer config", []byte(`{"chat_template": "x"}`), "a/tokenizer_config.json", Class{Kind: Tokenizer, Format: FormatJSON, Named: FormatJSON}},
		{"chat template file", []byte("{% for m in messages %}"), "chat_template.jinja", Class{Kind: ChatTemplate, Format: FormatText, Named: FormatText, Dialect: DialectJinja}},
		{"name with upper case", []byte("GGUF"), "Q4.GGUF", Class{Kind: Weights, Format: FormatGGUF, Named: FormatGGUF}},
		{"other file", []byte("hello"), "README.md", Class{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, Classify(tc.head, tc.path))
		})
	}
}

func TestBudget(t *testing.T) {
	data := bytes.Repeat([]byte("x"), 100)
	cases := []struct {
		name   string
		limits Limits
		reads  []int
		want   string
	}{
		{"inside the limits", Limits{Bytes: 100, Reads: 2}, []int{60, 40}, ""},
		{"past the bytes", Limits{Bytes: 99, Reads: 10}, []int{60, 40}, "bytes"},
		{"past the reads", Limits{Bytes: 1000, Reads: 1}, []int{1, 1}, "reads"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := Memory("x.bin", data).Open(NewBudget(tc.limits))
			require.NoError(t, err)
			var last error
			off := int64(0)
			for _, n := range tc.reads {
				_, last = b.ReadAt(make([]byte, n), off)
				off += int64(n)
			}
			if tc.want == "" {
				assert.True(t, last == nil || errors.Is(last, io.EOF), last)
				return
			}
			var be *BudgetError
			require.ErrorAs(t, last, &be)
			assert.Equal(t, tc.want, be.Limit)
		})
	}
}

func TestBlob(t *testing.T) {
	budget := NewBudget(Limits{Bytes: 1 << 20, Reads: 100})
	b, err := Memory("x.bin", []byte("0123456789")).Open(budget)
	require.NoError(t, err)

	buf := make([]byte, 8)
	n, err := b.ReadAt(buf, 6)
	assert.Equal(t, 4, n)
	require.ErrorIs(t, err, io.EOF)
	assert.Equal(t, int64(4), budget.Used(), "a read past the end charges only the bytes of the part")

	s := b.Section(3, 100)
	assert.Equal(t, int64(7), s.Size(), "a section ends at the end of the blob")
	got, err := s.Bytes(16)
	require.NoError(t, err)
	assert.Equal(t, "3456789", string(got))

	_, err = b.Bytes(9)
	require.ErrorContains(t, err, "over the limit of 9")
}

func TestRange(t *testing.T) {
	parent := Memory("m.gguf", []byte("GGUF....{{ x }}...."))
	child := parent.Range(Class{Kind: ChatTemplate, Format: FormatText, Dialect: DialectJinja}, "tokenizer.chat_template", 8, 7)
	b, err := child.Open(NewBudget(Limits{Bytes: 100, Reads: 10}))
	require.NoError(t, err)
	got, err := b.Bytes(100)
	require.NoError(t, err)
	assert.Equal(t, "{{ x }}", string(got))
	assert.Equal(t, "m.gguf#tokenizer.chat_template", child.Ref())
	assert.Equal(t, int64(8), child.Origin.Offset)
	assert.Same(t, parent, child.Parent)
}

// TestRangeOfARange keeps the offset of a part absolute in the root file,
// so that a finding names the byte that a reader of the file finds.
func TestRangeOfARange(t *testing.T) {
	file := Memory("m.pt", []byte("0123456789abcdefghij"))
	member := file.Range(Class{Kind: Weights, Format: FormatZip}, "archive/inner.zip", 4, 12)
	inner := member.Range(Class{Kind: Weights, Format: FormatPickle}, "archive/inner.zip/data.pkl", 3, 5)
	b, err := inner.Open(NewBudget(Limits{Bytes: 100, Reads: 10}))
	require.NoError(t, err)
	got, err := b.Bytes(100)
	require.NoError(t, err)
	assert.Equal(t, "789ab", string(got))
	assert.Equal(t, int64(4), member.Origin.Offset)
	assert.Equal(t, int64(7), inner.Origin.Offset)
	assert.Equal(t, int64(9), inner.FileOffset(2))
	assert.Equal(t, int64(2), file.FileOffset(2))

	decoded := file.Decoded(Class{Kind: Weights, Format: FormatPickle}, "gzip", []byte("abcdef"))
	assert.Equal(t, int64(-1), decoded.FileOffset(2))
	assert.Equal(t, int64(-1), decoded.Range(Class{Kind: Weights, Format: FormatPickle}, "x", 1, 2).Origin.Offset)
}

// streamFS gives files with no random access, as the git tree of the base
// commit does. A file holds data and then zero bytes up to size.
type streamFS struct {
	data []byte
	size int64
}

type streamFile struct {
	io.Reader
	size int64
}

func (f streamFile) Stat() (fs.FileInfo, error) { return fileInfo{size: f.size}, nil }
func (streamFile) Close() error                 { return nil }

type fileInfo struct{ size int64 }

func (fileInfo) Name() string       { return "m.gguf" }
func (i fileInfo) Size() int64      { return i.size }
func (fileInfo) Mode() fs.FileMode  { return 0o444 }
func (fileInfo) ModTime() time.Time { return time.Time{} }
func (fileInfo) IsDir() bool        { return false }
func (fileInfo) Sys() any           { return nil }

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func (s streamFS) Open(string) (fs.File, error) {
	pad := io.LimitReader(zeros{}, s.size-int64(len(s.data)))
	return streamFile{Reader: io.MultiReader(bytes.NewReader(s.data), pad), size: s.size}, nil
}

func TestLocal(t *testing.T) {
	gguf := []byte("GGUF\x03\x00\x00\x00rest")
	cases := []struct {
		name   string
		fsys   fs.FS
		size   int64
		parts  int
		unread int
	}{
		{"random access", fstest.MapFS{"m.gguf": {Data: gguf}}, int64(len(gguf)), 1, 0},
		{"stream", streamFS{data: gguf, size: int64(len(gguf))}, int64(len(gguf)), 1, 0},
		{"stream over 64 MiB", streamFS{data: gguf, size: 64<<20 + 1}, 64<<20 + 1, 1, 0},
		{"stream over the limit is unread", streamFS{data: gguf, size: maxSpooled + 1}, 0, 0, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, err := Local(tc.fsys, "m.gguf")
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, a.Close()) })
			require.Len(t, a.Parts, tc.parts)
			assert.Len(t, a.Unread, tc.unread)
			if tc.parts == 0 {
				return
			}
			p := a.Parts[0]
			assert.Equal(t, FormatGGUF, p.Format)
			assert.Equal(t, tc.size, p.Size)
			b, err := p.Open(NewBudget(Limits{Bytes: 100, Reads: 10}))
			require.NoError(t, err)
			got := make([]byte, len(gguf))
			_, err = b.ReadAt(got, 0)
			require.NoError(t, err)
			assert.Equal(t, gguf, got)
		})
	}

	_, err := Local(fstest.MapFS{}, "missing.gguf")
	require.ErrorIs(t, err, fs.ErrNotExist)
}

// TestLocalSpoolsOnlyWhatAReadNeeds reads a stream of 64 MiB through a
// temporary file. A read of the start copies only the start, and Close
// removes the file.
func TestLocalSpoolsOnlyWhatAReadNeeds(t *testing.T) {
	size := int64(64 << 20)
	a, err := Local(streamFS{data: []byte("GGUF\x03\x00\x00\x00"), size: size}, "m.gguf")
	require.NoError(t, err)
	require.Len(t, a.closers, 1)
	s, ok := a.closers[0].(*spool)
	require.True(t, ok)
	assert.Equal(t, int64(SniffLen), s.n, "the classify step copies only the sniffed bytes")

	end := make([]byte, 4)
	n, err := s.ReadAt(end, size-2)
	assert.ErrorIs(t, err, io.EOF)
	assert.Equal(t, 2, n)
	assert.Equal(t, size, s.n)

	require.NoError(t, a.Close())
	_, err = os.Stat(s.tmp.Name())
	assert.ErrorIs(t, err, fs.ErrNotExist, "Close removes the temporary file")
}
