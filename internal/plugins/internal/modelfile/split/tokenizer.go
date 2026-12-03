package split

import (
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
)

// maxConfig is the largest tokenizer_config.json that the splitter reads.
// A config with a large added_tokens_decoder holds a few MiB.
const maxConfig = 32 << 20

// tokenizerSplitters give the chat template of tokenizer_config.json and
// chat_template.json. transformers reads the chat_template field as a
// string, or as a list of named templates. A chat_template.jinja file is a
// chat template part already, so it needs no split.
var tokenizerSplitters = []Splitter{{
	Name: "tokenizer-chat-template",
	Accepts: func(p *artifact.Part) bool {
		return p.Format == artifact.FormatJSON && (p.Kind == artifact.Tokenizer || p.Kind == artifact.Config)
	},
	Split: func(s *view.Session, p *artifact.Part) ([]*artifact.Part, error) {
		b, err := p.Open(s.Budget)
		if err != nil {
			return nil, err
		}
		data, err := b.Bytes(maxConfig)
		if err != nil {
			return nil, err
		}
		var doc struct {
			ChatTemplate json.RawMessage `json:"chat_template"`
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			return nil, fmt.Errorf("read the JSON: %w", err)
		}
		return chatTemplates(p, doc.ChatTemplate)
	},
}}

func chatTemplates(p *artifact.Part, raw json.RawMessage) ([]*artifact.Part, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		return []*artifact.Part{p.Decoded(jinjaTemplate, "/chat_template", []byte(one))}, nil
	}
	var named []struct {
		Name     string  `json:"name"`
		Template *string `json:"template"`
	}
	if err := json.Unmarshal(raw, &named); err != nil {
		return nil, fmt.Errorf("chat_template is not a string or a list of named templates: %w", err)
	}
	var out []*artifact.Part
	for i, n := range named {
		if n.Template == nil {
			return out, fmt.Errorf("chat_template item %d has no template string", i)
		}
		out = append(out, p.Decoded(jinjaTemplate, "/chat_template/"+strconv.Itoa(i)+"/template", []byte(*n.Template)))
	}
	return out, nil
}
