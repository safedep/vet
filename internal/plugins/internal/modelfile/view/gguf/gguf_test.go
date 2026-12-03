package gguf_test

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check/checktest"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view/gguf"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view/viewtest"
)

const template = "{{ messages[0].content }}"

func model() *checktest.GGUF {
	g := &checktest.GGUF{}
	g.Str("general.architecture", "llama").Str(gguf.ChatTemplateKey, template).Strs("tokenizer.ggml.tokens", "a", "b")
	return g.F32("w1", 8, 0).F32("w2", 16, 32)
}

func TestParseLayout(t *testing.T) {
	data := model().Bytes()
	f, err := gguf.Parse(viewtest.Blob(t, data))
	require.NoError(t, err)
	assert.Equal(t, uint32(3), f.Version)
	assert.Equal(t, uint64(32), f.Alignment)
	assert.Len(t, f.KVs, 3)
	assert.Equal(t, []string{"w1", "w2"}, []string{f.Tensors[0].Name, f.Tensors[1].Name})
	assert.Zero(t, f.DataStart%32)
	assert.Equal(t, f.DataStart+32+64, f.DataEnd)
	assert.Equal(t, view.Region{Offset: int64(len(data)), Len: 0}, f.Trailing())
	assert.Empty(t, f.Gaps)
	assert.Empty(t, f.Overlaps)
	assert.Empty(t, f.Unaligned)
	assert.Empty(t, f.Duplicates)

	ts := f.ChatTemplates()
	require.Len(t, ts, 1)
	assert.Equal(t, template, ts[0].Str)
	assert.Equal(t, template, string(data[ts[0].Offset:ts[0].Offset+int64(ts[0].Len)]), "the offset points at the text")
}

func TestParseFindsLayoutFaults(t *testing.T) {
	cases := []struct {
		name  string
		build func(*checktest.GGUF)
		check func(*testing.T, *gguf.File)
	}{
		{"trailing bytes", func(g *checktest.GGUF) { g.Trailing = []byte("MZ\x90\x00payload") }, func(t *testing.T, f *gguf.File) {
			assert.Equal(t, int64(11), f.Trailing().Len)
		}},
		{"padding of the last tensor is not trailing", func(g *checktest.GGUF) { g.F32("w3", 3, 96) }, func(t *testing.T, f *gguf.File) {
			assert.Equal(t, int64(12), f.DataEnd-f.DataStart-96)
			assert.Zero(t, f.Trailing().Len)
		}},
		{"gap past the alignment", func(g *checktest.GGUF) { g.F32("w3", 8, 4096) }, func(t *testing.T, f *gguf.File) {
			require.Len(t, f.Gaps, 1)
			assert.Equal(t, int64(4096-96), f.Gaps[0].Len)
		}},
		{"overlap", func(g *checktest.GGUF) { g.F32("w3", 8, 16) }, func(t *testing.T, f *gguf.File) {
			assert.Equal(t, []string{"w3", "w2"}, f.Overlaps, "w3 starts inside w1, and w2 inside w3")
			assert.Equal(t, []string{"w3"}, f.Unaligned)
		}},
		{"duplicate key and tensor", func(g *checktest.GGUF) { g.Str(gguf.ChatTemplateKey, "x").F32("w1", 8, 96) }, func(t *testing.T, f *gguf.File) {
			require.Len(t, f.Duplicates, 2)
			assert.Equal(t, gguf.Duplicate{Name: gguf.ChatTemplateKey, Offset: f.Duplicates[0].Offset}, f.Duplicates[0])
			assert.True(t, f.Duplicates[1].Tensor)
			assert.Len(t, f.ChatTemplates(), 2)
		}},
		{"named template and alignment", func(g *checktest.GGUF) {
			g.Str(gguf.ChatTemplateKey+".tool_use", "t").U32("general.alignment", 64)
			g.Alignment = 64
		}, func(t *testing.T, f *gguf.File) {
			assert.Equal(t, uint64(64), f.Alignment)
			assert.Zero(t, f.DataStart%64)
			assert.Len(t, f.ChatTemplates(), 2)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := model()
			tc.build(g)
			f, err := gguf.Parse(viewtest.Blob(t, g.Bytes()))
			require.NoError(t, err)
			tc.check(t, f)
		})
	}
}

func TestParseRejects(t *testing.T) {
	u64 := func(v uint64) []byte { return binary.LittleEndian.AppendUint64(nil, v) }
	head := func(version uint32, tensors, kvs uint64) []byte {
		b := append([]byte("GGUF"), binary.LittleEndian.AppendUint32(nil, version)...)
		return append(append(b, u64(tensors)...), u64(kvs)...)
	}
	key := func(k string, typ uint32) []byte {
		return append(append(u64(uint64(len(k))), k...), binary.LittleEndian.AppendUint32(nil, typ)...)
	}
	full := model().Bytes()
	cases := []struct {
		name  string
		data  []byte
		limit bool
		want  string
	}{
		{"magic", []byte("GGUX\x03\x00\x00\x00"), false, "GGUF magic"},
		{"version 1", head(1, 0, 0), false, "version 1"},
		{"version 4", head(4, 0, 0), false, "version 4"},
		{"too many keys", head(3, 0, 1<<20), true, "over the limits"},
		{"truncated header", head(3, 0, 1)[:20], false, "ends inside the header"},
		{"string past the end", append(append(head(3, 0, 1), key("k", 8)...), u64(1<<20)...), false, "runs past the end"},
		{"string over the limit", append(append(head(3, 0, 1), key("k", 8)...), u64(1<<40)...), true, "over the limit"},
		{"key over the limit", append(head(3, 0, 1), u64(1<<20)...), true, "over the limit"},
		{"array over the limit", append(append(append(head(3, 0, 1), key("k", 9)...), 8, 0, 0, 0), u64(1<<30)...), true, "over the limit"},
		{"array past the end", append(append(append(head(3, 0, 1), key("k", 9)...), 4, 0, 0, 0), u64(1<<20)...), false, "runs past the end"},
		{"nested array", append(append(append(head(3, 0, 1), key("k", 9)...), 9, 0, 0, 0), u64(1)...), false, "item type 9"},
		{"unknown value type", append(head(3, 0, 1), key("k", 13)...), false, "unknown value type"},
		{"bool of 2", append(append(head(3, 0, 1), key("k", 7)...), 2), false, "bool value 2"},
		{"alignment not a power of two", append(append(head(3, 0, 1), key("general.alignment", 4)...), 24, 0, 0, 0), false, "power of two"},
		{"alignment over the limit", append(append(head(3, 0, 1), key("general.alignment", 4)...), 0, 0, 0, 0x40), true, "over the limit"},
		{"tensor data past the end", full[:len(full)-8], false, "past the end of the file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := gguf.Parse(viewtest.Blob(t, tc.data))
			var fe *view.FormatError
			require.ErrorAs(t, err, &fe)
			assert.Equal(t, tc.limit, fe.Limit)
			assert.Contains(t, fe.Reason, tc.want)
		})
	}
}

func TestParseRejectsBadTensors(t *testing.T) {
	cases := []struct {
		name   string
		tensor checktest.GGUFTensor
		want   string
	}{
		{"no dimensions", checktest.GGUFTensor{Name: "t", Type: 0}, "0 dimensions"},
		{"zero dimension", checktest.GGUFTensor{Name: "t", Dims: []uint64{0}}, "dimension 0"},
		{"size overflow", checktest.GGUFTensor{Name: "t", Dims: []uint64{1 << 40, 1 << 30}}, "dimension"},
		{"unknown type", checktest.GGUFTensor{Name: "t", Dims: []uint64{32}, Type: 4}, "unknown ggml type 4"},
		{"row not a multiple of the block", checktest.GGUFTensor{Name: "t", Dims: []uint64{33}, Type: 2}, "not a multiple"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := &checktest.GGUF{Tensors: []checktest.GGUFTensor{tc.tensor}}
			_, err := gguf.Parse(viewtest.Blob(t, g.Bytes()))
			var fe *view.FormatError
			require.ErrorAs(t, err, &fe)
			assert.Contains(t, fe.Reason, tc.want)
		})
	}
}

func TestParseKeepsBudgetErrors(t *testing.T) {
	p := artifact.Memory("m.gguf", model().Bytes())
	b, err := p.Open(artifact.NewBudget(artifact.Limits{Bytes: 16, Reads: 10}))
	require.NoError(t, err)
	_, err = gguf.Parse(b)
	var be *artifact.BudgetError
	require.ErrorAs(t, err, &be)
	var fe *view.FormatError
	assert.False(t, errors.As(err, &fe), "a budget error is not a broken file")
}

func TestOfReadsOnlyGGUF(t *testing.T) {
	s := view.NewSession(artifact.NewBudget(artifact.Limits{Bytes: 1 << 20, Reads: 100}))
	f, err := gguf.Of(s, artifact.Memory("m.gguf", model().Bytes()))
	require.NoError(t, err)
	assert.Len(t, f.Tensors, 2)
	_, err = gguf.Of(s, artifact.Memory("m.safetensors", []byte("x")))
	assert.ErrorIs(t, err, view.ErrNotApplicable)
}

func FuzzParse(f *testing.F) {
	g := model()
	g.Trailing = []byte("PK\x03\x04")
	f.Add(g.Bytes())
	f.Add(model().F32("w3", 8, 16).Bytes())
	f.Add([]byte("GGUF\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		viewtest.Capped(t, data, 64, func() {
			if _, err := gguf.Parse(viewtest.Blob(t, data)); err != nil {
				var fe *view.FormatError
				assert.ErrorAs(t, err, &fe)
			}
		})
	})
}
