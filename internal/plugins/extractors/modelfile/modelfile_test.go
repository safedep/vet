package modelfile_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/simplefileapi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/plugins/extractors/modelfile"
	"github.com/safedep/vet/v2/internal/plugins/extractors/scalibr"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check/checktest"
	"github.com/safedep/vet/v2/model"
)

func TestFileRequired(t *testing.T) {
	e := modelfile.New()
	for p, want := range map[string]bool{
		"models/q4.gguf":           true,
		"model.safetensors":        true,
		"pytorch_model.bin":        true,
		"ckpt/epoch=3.ckpt":        true,
		"clf.joblib":               true,
		"arrays.npz":               true,
		"hf/tokenizer_config.json": true,
		"hf/chat_template.jinja":   true,
		"hf/chat_template.json":    true,
		"blobs/sha256-0a1b":        true,
		"weights.dat":              true,
		"README.md":                false,
		"config.json":              false,
		"src/main.go":              false,
		"hf/tokenizer.json":        false,
	} {
		assert.Equal(t, want, e.FileRequired(simplefileapi.New(p, nil)), p)
	}
}

// TestLFSPointerIsReported reads a Git LFS pointer in place of a model.
// It gives no manifest, and a skip that the engine reports, so a checkout
// with no LFS does not read as checked.
func TestLFSPointerIsReported(t *testing.T) {
	for _, tc := range []struct{ path, data string }{
		{"q4.gguf", "version https://git-lfs.github.com/spec/v1\noid sha256:4d7a\nsize 4683073184\n"},
		{"pytorch_model.bin", "version https://git-lfs.github.com/spec/v1\n"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, tc.path), []byte(tc.data), 0o600))
			ms, errs := scalibr.ExtractFile(context.Background(), scalibr.File{Root: dir, Path: tc.path}, []filesystem.Extractor{modelfile.New()})
			assert.Empty(t, ms)
			require.Len(t, errs, 1)
			var skip *scalibr.Skipped
			require.ErrorAs(t, errs[0], &skip)
			assert.Equal(t, modelfile.CodeLFSPointer, skip.Code)
			assert.NotContains(t, skip.Message, tc.path, "one message for each pointer, so the engine counts them in one diagnostic")
		})
	}
}

func TestOnlyAModelIsAManifest(t *testing.T) {
	gguf := (&checktest.GGUF{}).Str("general.architecture", "llama").F32("w", 256, 0).Bytes()
	cases := []struct {
		path string
		data []byte
		want bool
	}{
		{"q4.gguf", gguf, true},
		{"model.pkl", checktest.Pickle("collections.OrderedDict"), true},
		{"tokenizer_config.json", []byte(`{"chat_template": "{{ x }}"}`), true},
		{"firmware.bin", []byte("\x00\x01\x02\x03 not a model"), false},
		{"pytorch_model.bin", []byte("PK\x03\x04 a torch zip"), true},
		{"weights.dat", gguf, true},
		{"blobs/sha256-0a1b", checktest.Pickle("os.system"), true},
		{"Makefile", []byte("all:\n\tgo build ./...\n"), false},
		{"empty.gguf", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			dir := t.TempDir()
			full := filepath.Join(dir, filepath.FromSlash(tc.path))
			require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o700))
			require.NoError(t, os.WriteFile(full, tc.data, 0o600))
			ms, errs := scalibr.ExtractFile(context.Background(), scalibr.File{Root: dir, Path: tc.path}, []filesystem.Extractor{modelfile.New()})
			assert.Empty(t, errs)
			if !tc.want {
				assert.Empty(t, ms)
				return
			}
			require.Len(t, ms, 1)
			assert.Equal(t, model.ManifestKindModel, ms[0].Kind)
			assert.Empty(t, ms[0].Packages)
			assert.True(t, scalibr.ReadsFileOnly(modelfile.New()))
		})
	}
}
