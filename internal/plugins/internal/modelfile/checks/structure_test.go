package checks

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check/checktest"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/scan"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/split"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
)

// weights returns a GGUF file of 1 KiB of tensor data: a real layout with
// the normal padding of 32 bytes.
func weights() *checktest.GGUF {
	g := &checktest.GGUF{}
	return g.Str("general.architecture", "llama").F32("a", 200, 0).F32("b", 56, 800)
}

// exactSafetensors covers its 1 KiB of data exactly.
const exactSafetensors = `{"__metadata__":{"format":"pt"},"a":{"dtype":"F32","shape":[200],"data_offsets":[0,800]},"b":{"dtype":"F32","shape":[56],"data_offsets":[800,1024]}}`

func signalsOf(r *scan.Result) []string {
	var out []string
	for _, s := range r.Signals {
		out = append(out, fmt.Sprintf("%s %s", s.At.Key, s.Grade))
	}
	return out
}

func TestModelPayloadCarrier(t *testing.T) {
	withTail := func(tail string) []byte {
		g := weights()
		g.Trailing = []byte(tail)
		return g.Bytes()
	}
	cases := []struct {
		name string
		path string
		data []byte
		want []string
	}{
		{"gguf with the normal padding", "q4.gguf", weights().F32("c", 3, 1024).Bytes(), nil},
		{"executable after the gguf data", "q4.gguf", withTail("MZ\x90\x00" + strings.Repeat("x", 4092)), []string{"trailing runs-code"}},
		{"elf after the gguf data", "q4.gguf", withTail("\x7fELF\x02\x01"), []string{"trailing runs-code"}},
		{"zip after the gguf data", "q4.gguf", withTail("PK\x03\x04rest"), []string{"trailing evasive"}},
		{"unknown bytes after the gguf data", "q4.gguf", withTail("\x01\x02\x03"), []string{"trailing unknown"}},
		{"gap between gguf tensors", "q4.gguf", weights().F32("c", 8, 8192).Bytes(), []string{"gap:1 unknown"}},
		{"gguf with no tensors", "vocab.gguf", (&checktest.GGUF{}).Str("general.architecture", "llama").Bytes(), []string{"no-tensors unknown"}},
		{"small gguf", "q4.gguf", (&checktest.GGUF{}).F32("a", 8, 0).Bytes(), []string{"small unknown"}},
		{"safetensors that its offsets cover", "model.safetensors", checktest.Safetensors(exactSafetensors, make([]byte, 1024)), nil},
		{"safetensors with trailing bytes", "model.safetensors", checktest.Safetensors(exactSafetensors, append(make([]byte, 1024), "PK\x03\x04"...)), []string{"trailing evasive"}},
		{"safetensors with a gap", "model.safetensors", checktest.Safetensors(`{"a":{"dtype":"U8","shape":[512],"data_offsets":[0,512]},"b":{"dtype":"U8","shape":[512],"data_offsets":[1024,1536]}}`, append(append(make([]byte, 512), "#!/bin/sh\n"...), make([]byte, 1014)...)), []string{"gap:1 runs-code"}},
		{"safetensors decoy of 42 bytes", "model.safetensors", checktest.Safetensors(`{"__metadata__":{"a":"b"}}`, make([]byte, 8))[:42], []string{"no-tensors unknown", "trailing unknown"}},
		{"gguf with a safetensors name", "model.safetensors", weights().Bytes(), []string{"magic:safetensors:gguf evasive"}},
		{"zip with a gguf name", "q4.gguf", torchZip(t, "archive/data.pkl"), []string{"magic:gguf:zip evasive"}},
		{"torch zip", "pytorch_model.bin", torchZip(t, "archive/data.pkl"), nil},
		{"compressed pickle", "frame.pkl", gzipped(t, checktest.Pickle("collections.OrderedDict")), nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := checktest.Run(modelPayloadCarrier, checktest.File(tc.path, tc.data))
			assert.False(t, r.Partial, r.Diagnostics)
			assert.Equal(t, tc.want, signalsOf(r))
		})
	}
}

// TestModelPayloadCarrierLeavesWrappers keeps a 7z or an xz wrapper out
// of the check. The evasive-model-archive check reports it.
func TestModelPayloadCarrierLeavesWrappers(t *testing.T) {
	for name, data := range map[string]string{"pytorch_model.bin": "7z\xbc\xaf\x27\x1c\x00\x04", "model.joblib": "\xfd7zXZ\x00\x00\x04"} {
		r := checktest.Run(modelPayloadCarrier, checktest.File(name, []byte(data)))
		assert.Empty(t, r.Signals, name)
	}
}

func gzipped(t *testing.T, data []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, err := w.Write(data)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return buf.Bytes()
}

func TestModelPayloadCarrierSignal(t *testing.T) {
	g := weights()
	g.Trailing = []byte("MZ\x90\x00payload")
	data := g.Bytes()
	r := checktest.Run(modelPayloadCarrier, checktest.File("m/q4.gguf", data))
	require.Len(t, r.Signals, 1)
	off := len(data) - 11
	sum := sha256.Sum256(data[off:])
	assert.Equal(t, check.Signal{
		Check: "model-payload-carrier", Technique: TechniqueModelPayloadCarrier, Origin: artifact.Origin{Path: "m/q4.gguf", Offset: -1},
		At: check.At{Offset: int64(off), HasOffset: true, Key: "trailing"}, FileOffset: int64(off),
		Title:   "The GGUF file has 11 bytes after the tensor data, and they start as a Windows executable (MZ)",
		Visible: fmt.Sprintf("11 bytes at offset %d, sha256 %s", off, hex.EncodeToString(sum[:])),
		Grade:   check.RunsCode, Proof: check.Structural,
	}, r.Signals[0])
}

func TestMalformedModelFile(t *testing.T) {
	count := func(tensors, kvs uint64) []byte {
		b := append([]byte("GGUF"), 3, 0, 0, 0)
		return binary.LittleEndian.AppendUint64(binary.LittleEndian.AppendUint64(b, tensors), kvs)
	}
	cases := []struct {
		name string
		path string
		data []byte
		want []string
	}{
		{"clean gguf", "q4.gguf", weights().Bytes(), nil},
		{"duplicate key", "q4.gguf", weights().Str("general.architecture", "qwen3").Bytes(), []string{"duplicate:general.architecture evasive"}},
		{"duplicate tensor", "q4.gguf", weights().F32("a", 8, 1024).Bytes(), []string{"duplicate:tensor:a evasive"}},
		{"overlap and unaligned tensor", "q4.gguf", weights().F32("c", 8, 100).Bytes(), []string{"overlap evasive", "unaligned unknown"}},
		{"version 9", "q4.gguf", []byte("GGUF\x09\x00\x00\x00"), []string{"format unknown"}},
		{"header over the limits", "q4.gguf", count(1<<30, 0), []string{"limit evasive"}},
		{"truncated gguf", "q4.gguf", weights().Bytes()[:200], []string{"format unknown"}},
		{"chat template as an array", "q4.gguf", weights().Strs("tokenizer.chat_template", "{{ cycler.__init__ }}").Bytes(), []string{"template-type:tokenizer.chat_template evasive"}},
		{"named chat template as a number", "q4.gguf", weights().U32("tokenizer.chat_template.tool_use", 7).Bytes(), []string{"template-type:tokenizer.chat_template.tool_use evasive"}},
		{"near miss: a key that only starts like one", "q4.gguf", weights().U32("tokenizer.chat_templates", 7).Bytes(), nil},
		{"clean safetensors", "model.safetensors", checktest.Safetensors(exactSafetensors, make([]byte, 1024)), nil},
		{"duplicate safetensors key", "model.safetensors", checktest.Safetensors(`{"a":{"dtype":"U8","shape":[4],"data_offsets":[0,4]},"a":{"dtype":"U8","shape":[4],"data_offsets":[4,8]}}`, make([]byte, 8)), []string{"duplicate:a evasive"}},
		{"safetensors overlap", "model.safetensors", checktest.Safetensors(`{"a":{"dtype":"U8","shape":[8],"data_offsets":[0,8]},"b":{"dtype":"U8","shape":[4],"data_offsets":[4,8]}}`, make([]byte, 8)), []string{"overlap evasive"}},
		{"safetensors header over the limit", "model.safetensors", binary.LittleEndian.AppendUint64(nil, 200_000_000), []string{"limit evasive"}},
		{"safetensors size that does not match the shape", "model.safetensors", checktest.Safetensors(`{"a":{"dtype":"F32","shape":[4],"data_offsets":[0,4]}}`, make([]byte, 4)), []string{"format unknown"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := checktest.Run(malformedModelFile, checktest.File(tc.path, tc.data))
			assert.Equal(t, tc.want, signalsOf(r))
		})
	}
}

func TestMalformedModelFileSignal(t *testing.T) {
	r := checktest.Run(malformedModelFile, checktest.File("q4.gguf", []byte("GGUF\x09\x00\x00\x00")))
	require.Len(t, r.Signals, 1)
	assert.Equal(t, check.Signal{
		Check: "malformed-model-file", Technique: TechniqueMalformedModelFile, Origin: artifact.Origin{Path: "q4.gguf", Offset: -1},
		At: check.At{Offset: 4, HasOffset: true, Key: "format"}, FileOffset: 4,
		Title: "The GGUF file breaks its format: version 9 is not 2 or 3",
		Grade: check.Unknown, Proof: check.Structural,
	}, r.Signals[0])
}

// TestStructureChecksStopAtTheBudget keeps a budget error out of the
// signals: the file is partly checked, not malformed.
func TestStructureChecksStopAtTheBudget(t *testing.T) {
	a := &artifact.Artifact{Parts: []*artifact.Part{checktest.File("q4.gguf", weights().Bytes())}}
	s := view.NewSession(artifact.NewBudget(artifact.Limits{Bytes: 64, Reads: 10}))
	r := scan.Run(context.Background(), s, a, split.All(), structureChecks)
	assert.Empty(t, r.Signals)
	assert.True(t, r.Partial)
	assert.Contains(t, strings.Join(r.Diagnostics, "\n"), "budget")
}
