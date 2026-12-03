// Package tmpl is the neutral view of a chat template. A Jinja template
// (Hugging Face and GGUF) and a Go template (Ollama) both parse into one
// AST, so one rule covers both dialects. vet parses a template and never
// renders it: a renderer of a hostile template can run code.
package tmpl

import (
	"fmt"
	"strings"
	"sync"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
)

// maxSource is the largest template that the view reads. The largest of
// the 1,638 real templates of the research corpus has 245 KB.
const maxSource = 1 << 20

// Template is a parsed chat template.
type Template struct {
	Dialect artifact.Dialect
	Source  string
	Body    []Node

	once  sync.Once
	facts *Facts
}

// Line returns the line of a byte offset of the source, from 1.
func (t *Template) Line(off int) int {
	return strings.Count(t.Source[:min(max(off, 0), len(t.Source))], "\n") + 1
}

// SyntaxError is a template that does not parse. A check reports it and
// never takes the template as clean.
type SyntaxError struct {
	Offset int
	Reason string
}

func (e *SyntaxError) Error() string { return fmt.Sprintf("offset %d: %s", e.Offset, e.Reason) }

func errAt(off int, format string, args ...any) error {
	return &SyntaxError{Offset: off, Reason: fmt.Sprintf(format, args...)}
}

func dialect(d artifact.Dialect) func(*artifact.Part) bool {
	return func(p *artifact.Part) bool { return p.Kind == artifact.ChatTemplate && p.Dialect == d }
}

func read(parse func(string) (*Template, error)) func(*artifact.Blob) (*Template, error) {
	return func(b *artifact.Blob) (*Template, error) {
		src, err := b.Bytes(maxSource)
		if err != nil {
			return nil, err
		}
		return parse(string(src))
	}
}

// Each dialect has its own view, because a view parses from the bytes of a
// part and only the part knows its dialect.
var (
	jinja  = view.New("tmpl-jinja", dialect(artifact.DialectJinja), read(ParseJinja))
	goTmpl = view.New("tmpl-go", dialect(artifact.DialectGoTemplate), read(ParseGo))
)

// Of returns the template view of a chat template part. A template that
// does not parse gives a *SyntaxError.
func Of(s *view.Session, p *artifact.Part) (*Template, error) {
	if p.Dialect == artifact.DialectGoTemplate {
		return goTmpl.Of(s, p)
	}
	return jinja.Of(s, p)
}
