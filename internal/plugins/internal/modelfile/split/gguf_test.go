package split_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check/checktest"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/split"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
)

func session() *view.Session {
	return view.NewSession(artifact.NewBudget(artifact.Limits{Bytes: 1 << 20, Reads: 100}))
}

func TestGGUFChatTemplates(t *testing.T) {
	g := &checktest.GGUF{}
	g.Str("general.architecture", "qwen3").Str("tokenizer.chat_template", "{{ a }}").Str("tokenizer.chat_template.tool_use", "{{ b }}")
	data := g.F32("w", 8, 0).Bytes()
	parts, errs := split.Expand(session(), []*artifact.Part{artifact.Memory("q4.gguf", data)}, split.All())
	require.Empty(t, errs)
	require.Len(t, parts, 3)
	for i, want := range []string{"{{ a }}", "{{ b }}"} {
		p := parts[i+1]
		assert.Equal(t, artifact.ChatTemplate, p.Kind)
		assert.Equal(t, artifact.DialectJinja, p.Dialect)
		assert.Same(t, parts[0], p.Parent)
		b, err := p.Open(artifact.NewBudget(artifact.Limits{Bytes: 100, Reads: 10}))
		require.NoError(t, err)
		got, err := b.Bytes(100)
		require.NoError(t, err)
		assert.Equal(t, want, string(got))
		assert.Equal(t, want, string(data[p.Origin.Offset:p.Origin.Offset+p.Size]), "the part is a byte range of the file")
	}
	assert.Equal(t, "q4.gguf#tokenizer.chat_template.tool_use", parts[2].Ref())
}

func TestGGUFThatDoesNotParse(t *testing.T) {
	parts, errs := split.Expand(session(), []*artifact.Part{artifact.Memory("q4.gguf", []byte("GGUF\x09\x00\x00\x00"))}, split.All())
	assert.Len(t, parts, 1)
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], "version 9")
}
