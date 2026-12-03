// Package viewtest holds the helpers of the tests of the model views: a
// blob of bytes in memory, and the memory cap of a fuzz test.
package viewtest

import (
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
)

// Blob returns the bytes as a blob with a large budget.
func Blob(t testing.TB, data []byte) *artifact.Blob {
	t.Helper()
	b, err := artifact.Memory("test", data).Open(artifact.NewBudget(artifact.Limits{Bytes: 1 << 40, Reads: 1 << 40}))
	require.NoError(t, err)
	return b
}

// fixedCap covers the read buffer of a view and the small maps and slices
// of an empty header.
const fixedCap = 2 << 20

// Capped runs parse and fails the test when it allocates more than 2 MiB
// plus perByte bytes for each byte of the input. A view that allocates what
// a file claims fails it on a short input with a large length field.
func Capped(t *testing.T, data []byte, perByte uint64, parse func()) {
	t.Helper()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	parse()
	runtime.ReadMemStats(&after)
	limit := fixedCap + perByte*uint64(len(data))
	assert.LessOrEqual(t, after.TotalAlloc-before.TotalAlloc, limit, "the view allocated over its cap for %d bytes of input", len(data))
}
