package split

import (
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view/gguf"
)

// jinjaTemplate is the class of a chat template in Jinja.
var jinjaTemplate = artifact.Class{Kind: artifact.ChatTemplate, Format: artifact.FormatText, Dialect: artifact.DialectJinja}

// ggufSplitters give the chat templates of the GGUF metadata, each one as a
// byte range of the file, so a signal offset maps back into the file.
var ggufSplitters = []Splitter{{
	Name:    "gguf-chat-template",
	Accepts: func(p *artifact.Part) bool { return p.Format == artifact.FormatGGUF },
	Split: func(s *view.Session, p *artifact.Part) ([]*artifact.Part, error) {
		f, err := gguf.Of(s, p)
		if err != nil {
			return nil, err
		}
		var out []*artifact.Part
		for _, kv := range f.ChatTemplates() {
			out = append(out, p.Range(jinjaTemplate, kv.Key, kv.Offset, int64(kv.Len)))
		}
		return out, nil
	},
}}
