package safetensors_test

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check/checktest"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view/safetensors"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view/viewtest"
)

const exact = `{"__metadata__":{"format":"pt"},"b":{"dtype":"F32","shape":[2],"data_offsets":[16,24]},"a":{"dtype":"BF16","shape":[2,4],"data_offsets":[0,16]}}  `

func TestParse(t *testing.T) {
	data := checktest.Safetensors(exact, make([]byte, 24))
	f, err := safetensors.Parse(viewtest.Blob(t, data))
	require.NoError(t, err)
	assert.Equal(t, uint64(len(exact)), f.HeaderLen)
	assert.Equal(t, int64(8+len(exact)), f.DataStart)
	assert.Equal(t, []string{"a", "b"}, []string{f.Tensors[0].Name, f.Tensors[1].Name}, "the tensors are in the order of their data")
	assert.Equal(t, map[string]string{"format": "pt"}, f.Metadata)
	assert.Equal(t, len(`{"format":"pt"}`), f.MetadataSize)
	assert.Empty(t, f.Gaps)
	assert.Empty(t, f.Overlaps)
	assert.Empty(t, f.Duplicates)
	assert.Equal(t, view.Region{Offset: int64(len(data)), Len: 0}, f.Trailing, "the offsets cover the file exactly")
}

func TestParseFindsCoverageFaults(t *testing.T) {
	cases := []struct {
		name   string
		header string
		data   int
		check  func(*testing.T, *safetensors.File)
	}{
		{"gap", `{"a":{"dtype":"U8","shape":[4],"data_offsets":[0,4]},"b":{"dtype":"U8","shape":[4],"data_offsets":[100,104]}}`, 104, func(t *testing.T, f *safetensors.File) {
			require.Len(t, f.Gaps, 1)
			assert.Equal(t, view.Region{Offset: f.DataStart + 4, Len: 96}, f.Gaps[0])
		}},
		{"trailing bytes", `{"a":{"dtype":"U8","shape":[4],"data_offsets":[0,4]}}`, 4100, func(t *testing.T, f *safetensors.File) {
			assert.Equal(t, view.Region{Offset: f.DataStart + 4, Len: 4096}, f.Trailing)
		}},
		{"overlap", `{"a":{"dtype":"U8","shape":[8],"data_offsets":[0,8]},"b":{"dtype":"U8","shape":[4],"data_offsets":[4,8]}}`, 8, func(t *testing.T, f *safetensors.File) {
			assert.Equal(t, []string{"b"}, f.Overlaps)
		}},
		{"duplicate key", `{"a":{"dtype":"U8","shape":[4],"data_offsets":[0,4]},"a":{"dtype":"U8","shape":[4],"data_offsets":[4,8]}}`, 8, func(t *testing.T, f *safetensors.File) {
			assert.Equal(t, []string{"a"}, f.Duplicates)
			assert.Len(t, f.Tensors, 2)
		}},
		{"no tensors", `{"__metadata__":{}}`, 0, func(t *testing.T, f *safetensors.File) {
			assert.Empty(t, f.Tensors)
			assert.Zero(t, f.Trailing.Len)
		}},
		{"empty tensor at the start of a filled one", `{"a":{"dtype":"U8","shape":[4],"data_offsets":[0,4]},"e":{"dtype":"U8","shape":[0],"data_offsets":[0,0]},"f":{"dtype":"U8","shape":[2,0],"data_offsets":[4,4]}}`, 4, func(t *testing.T, f *safetensors.File) {
			assert.Empty(t, f.Overlaps)
			assert.Empty(t, f.Gaps)
			assert.Equal(t, []string{"e", "a", "f"}, []string{f.Tensors[0].Name, f.Tensors[1].Name, f.Tensors[2].Name}, "the empty tensor comes first")
		}},
		{"empty tensor in a filled one", `{"a":{"dtype":"U8","shape":[8],"data_offsets":[0,8]},"e":{"dtype":"U8","shape":[0],"data_offsets":[4,4]}}`, 8, func(t *testing.T, f *safetensors.File) {
			assert.Equal(t, []string{"e"}, f.Overlaps)
		}},
		{"FNUZ float8 dtypes", `{"a":{"dtype":"F8_E4M3FNUZ","shape":[2],"data_offsets":[0,2]},"b":{"dtype":"F8_E5M2FNUZ","shape":[2],"data_offsets":[2,4]}}`, 4, func(t *testing.T, f *safetensors.File) {
			assert.Len(t, f.Tensors, 2)
		}},
		{"sub-byte dtype", `{"a":{"dtype":"F4","shape":[2,4],"data_offsets":[0,4]}}`, 4, func(t *testing.T, f *safetensors.File) {
			assert.Len(t, f.Tensors, 1)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, err := safetensors.Parse(viewtest.Blob(t, checktest.Safetensors(tc.header, make([]byte, tc.data))))
			require.NoError(t, err)
			tc.check(t, f)
		})
	}
}

func TestParseRejects(t *testing.T) {
	length := func(n uint64, rest string) []byte { return append(binary.LittleEndian.AppendUint64(nil, n), rest...) }
	cases := []struct {
		name  string
		data  []byte
		limit bool
		want  string
	}{
		{"short file", []byte("\x10\x00"), false, "too few"},
		{"header over the limit", length(200_000_000, "{}"), true, "over the limit"},
		{"header past the end", length(1<<20, "{}"), false, "runs past the end"},
		{"not an object", checktest.Safetensors(`[1]`, nil), false, "does not start with {"},
		{"broken JSON", checktest.Safetensors(`{"a":`, nil), false, "not a JSON object"},
		{"data after the object", checktest.Safetensors(`{} {}`, nil), false, "data after"},
		{"metadata of numbers", checktest.Safetensors(`{"__metadata__":{"a":1}}`, nil), false, "not a map of strings"},
		{"one offset", checktest.Safetensors(`{"a":{"dtype":"U8","shape":[1],"data_offsets":[0]}}`, nil), false, "data offsets"},
		{"offsets in the wrong order", checktest.Safetensors(`{"a":{"dtype":"U8","shape":[1],"data_offsets":[4,0]}}`, nil), false, "data offsets"},
		{"negative offset", checktest.Safetensors(`{"a":{"dtype":"U8","shape":[1],"data_offsets":[-1,0]}}`, nil), false, "not a dtype"},
		{"unknown dtype", checktest.Safetensors(`{"a":{"dtype":"Q4","shape":[1],"data_offsets":[0,1]}}`, nil), false, "unknown dtype"},
		{"size does not match the shape", checktest.Safetensors(`{"a":{"dtype":"F32","shape":[2],"data_offsets":[0,4]}}`, make([]byte, 4)), false, "not the 2 items"},
		{"shape overflow", checktest.Safetensors(`{"a":{"dtype":"U8","shape":[4294967296,4294967296,2],"data_offsets":[0,0]}}`, nil), false, "over 2^64"},
		{"data past the end", checktest.Safetensors(`{"a":{"dtype":"U8","shape":[8],"data_offsets":[0,8]}}`, make([]byte, 4)), false, "past the end of the file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := safetensors.Parse(viewtest.Blob(t, tc.data))
			var fe *view.FormatError
			require.ErrorAs(t, err, &fe)
			assert.Equal(t, tc.limit, fe.Limit)
			assert.Contains(t, fe.Reason, tc.want)
		})
	}
}

func TestOf(t *testing.T) {
	s := view.NewSession(artifact.NewBudget(artifact.Limits{Bytes: 1 << 20, Reads: 10}))
	f, err := safetensors.Of(s, artifact.Memory("model.safetensors", checktest.Safetensors(exact, make([]byte, 24))))
	require.NoError(t, err)
	assert.Len(t, f.Tensors, 2)
	_, err = safetensors.Of(s, artifact.Memory("m.gguf", []byte("GGUF")))
	assert.ErrorIs(t, err, view.ErrNotApplicable)
}

func FuzzParse(f *testing.F) {
	f.Add(checktest.Safetensors(exact, make([]byte, 24)))
	f.Add(checktest.Safetensors(`{"a":{"dtype":"U8","shape":[4],"data_offsets":[0,4]},"a":{}}`, make([]byte, 8)))
	f.Add(binary.LittleEndian.AppendUint64(nil, 1<<62))
	f.Fuzz(func(t *testing.T, data []byte) {
		viewtest.Capped(t, data, 64, func() {
			if _, err := safetensors.Parse(viewtest.Blob(t, data)); err != nil {
				var fe *view.FormatError
				assert.ErrorAs(t, err, &fe)
			}
		})
	})
}
