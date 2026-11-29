package split

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
)

var text = artifact.Class{Kind: artifact.ChatTemplate, Format: artifact.FormatText, Dialect: artifact.DialectJinja}

func refs(parts []*artifact.Part) []string {
	var out []string
	for _, p := range parts {
		out = append(out, p.Ref())
	}
	return out
}

func TestExpand(t *testing.T) {
	session := func() *view.Session {
		return view.NewSession(artifact.NewBudget(artifact.Limits{Bytes: 100, Reads: 10}))
	}
	isGGUF := func(p *artifact.Part) bool { return p.Format == artifact.FormatGGUF }
	templates := Splitter{Name: "templates", Accepts: isGGUF, Split: func(_ *view.Session, p *artifact.Part) ([]*artifact.Part, error) {
		return []*artifact.Part{p.Range(text, "t1", 4, 2), p.Range(text, "t2", 6, 2)}, nil
	}}
	nested := Splitter{Name: "nested", Accepts: func(*artifact.Part) bool { return true }, Split: func(_ *view.Session, p *artifact.Part) ([]*artifact.Part, error) {
		return []*artifact.Part{p.Decoded(text, p.Origin.Element+"/in", []byte("x"))}, nil
	}}
	broken := Splitter{Name: "broken", Accepts: isGGUF, Split: func(_ *view.Session, p *artifact.Part) ([]*artifact.Part, error) {
		return []*artifact.Part{p.Range(text, "kept", 4, 2)}, errors.New("bad key")
	}}
	panics := Splitter{Name: "panics", Accepts: isGGUF, Split: func(*view.Session, *artifact.Part) ([]*artifact.Part, error) {
		panic("index out of range")
	}}
	cases := []struct {
		name      string
		splitters []Splitter
		want      []string
		errs      []string
	}{
		{"none", nil, []string{"m.gguf"}, nil},
		{"children after their parent", []Splitter{templates}, []string{"m.gguf", "m.gguf#t1", "m.gguf#t2"}, nil},
		{"depth limit", []Splitter{nested}, []string{"m.gguf", "m.gguf#/in", "m.gguf#/in/in", "m.gguf#/in/in/in"}, nil},
		{"an error keeps the parts", []Splitter{broken}, []string{"m.gguf", "m.gguf#kept"}, []string{"broken split of m.gguf: bad key"}},
		{"a panic is an error", []Splitter{panics}, []string{"m.gguf"}, []string{"panics split of m.gguf: the splitter stopped: index out of range"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parts, errs := Expand(session(), []*artifact.Part{artifact.Memory("m.gguf", []byte("GGUFabcd"))}, tc.splitters)
			assert.Equal(t, tc.want, refs(parts))
			var got []string
			for _, err := range errs {
				got = append(got, err.Error())
			}
			assert.Equal(t, tc.errs, got)
		})
	}
}
