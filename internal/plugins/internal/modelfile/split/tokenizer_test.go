package split_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/split"
)

func TestTokenizerChatTemplates(t *testing.T) {
	cases := []struct {
		name  string
		path  string
		json  string
		refs  []string
		texts []string
		err   string
	}{
		{"string", "m/tokenizer_config.json", `{"chat_template": "{{ a }}\n", "eos_token": "x"}`, []string{"m/tokenizer_config.json#/chat_template"}, []string{"{{ a }}\n"}, ""},
		{
			"named list", "tokenizer_config.json", `{"chat_template": [{"name": "default", "template": "{{ a }}"}, {"name": "tool_use", "template": "{{ b }}"}]}`,
			[]string{"tokenizer_config.json#/chat_template/0/template", "tokenizer_config.json#/chat_template/1/template"},
			[]string{"{{ a }}", "{{ b }}"},
			"",
		},
		{"processor config", "chat_template.json", `{"chat_template": "{{ c }}"}`, []string{"chat_template.json#/chat_template"}, []string{"{{ c }}"}, ""},
		{"no template", "tokenizer_config.json", `{"eos_token": "x"}`, nil, nil, ""},
		{"null template", "tokenizer_config.json", `{"chat_template": null}`, nil, nil, ""},
		{"not JSON", "tokenizer_config.json", `{"chat_template": `, nil, nil, "read the JSON"},
		{"number", "tokenizer_config.json", `{"chat_template": 7}`, nil, nil, "not a string or a list"},
		{"item with no template", "tokenizer_config.json", `{"chat_template": [{"name": "a", "template": "x"}, {"name": "b"}]}`, []string{"tokenizer_config.json#/chat_template/0/template"}, []string{"x"}, "item 1 has no template"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parts, errs := split.Expand(session(), []*artifact.Part{artifact.Memory(tc.path, []byte(tc.json))}, split.All())
			var refs, texts []string
			for _, p := range parts[1:] {
				refs = append(refs, p.Ref())
				assert.Equal(t, artifact.ChatTemplate, p.Kind)
				assert.Equal(t, artifact.DialectJinja, p.Dialect)
				assert.Equal(t, int64(-1), p.Origin.Offset, "a decoded string is not a byte range of the file")
				b, err := p.Open(artifact.NewBudget(artifact.Limits{Bytes: 100, Reads: 10}))
				require.NoError(t, err)
				data, err := b.Bytes(100)
				require.NoError(t, err)
				texts = append(texts, string(data))
			}
			assert.Equal(t, tc.refs, refs)
			assert.Equal(t, tc.texts, texts)
			if tc.err == "" {
				assert.Empty(t, errs)
				return
			}
			require.Len(t, errs, 1)
			assert.ErrorContains(t, errs[0], tc.err)
		})
	}
}

func TestChatTemplateFileNeedsNoSplit(t *testing.T) {
	parts, errs := split.Expand(session(), []*artifact.Part{artifact.Memory("chat_template.jinja", []byte("{{ a }}"))}, split.All())
	assert.Empty(t, errs)
	require.Len(t, parts, 1)
	assert.Equal(t, artifact.ChatTemplate, parts[0].Kind)
	assert.Equal(t, artifact.DialectJinja, parts[0].Dialect)
}
