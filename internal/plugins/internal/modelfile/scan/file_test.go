package scan_test

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check/checktest"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/checks"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/scan"
)

// TestLargeFileReadsOnlyTheHeader checks a sparse GGUF file of 5 GiB on
// disk. vet reads its header and its chat template, never its weights.
func TestLargeFileReadsOnlyTheHeader(t *testing.T) {
	const weights = 5 << 30
	g := &checktest.GGUF{Tensors: []checktest.GGUFTensor{{Name: "token_embd.weight", Dims: []uint64{weights / 4}}}}
	head := g.Str("general.architecture", "llama").Str("tokenizer.chat_template", "{% for m in messages %}{{ m.content }}{% endfor %}").Bytes()
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "q4.gguf"))
	require.NoError(t, err)
	_, err = f.Write(head)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(int64(len(head))+weights))
	require.NoError(t, f.Close())

	res, err := scan.File(context.Background(), os.DirFS(dir), "q4.gguf", scan.DefaultLimits, checks.All())
	require.NoError(t, err)
	assert.False(t, res.Partial, res.Diagnostics)
	assert.Empty(t, res.Signals)
	assert.Less(t, res.Bytes, int64(1<<20))
}

func TestFileThatIsNotThere(t *testing.T) {
	_, err := scan.File(context.Background(), fstest.MapFS{}, "q4.gguf", scan.DefaultLimits, checks.All())
	assert.ErrorIs(t, err, fs.ErrNotExist)
}
