package scan_test

import (
	"context"
	"errors"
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

// text is a view of a test, so a check can read a part through a session.
var text = view.New("text", func(*artifact.Part) bool { return true }, func(b *artifact.Blob) (string, error) {
	data, err := b.Bytes(1 << 20)
	return string(data), err
})

// word is a check of a test that gives a signal for each "evil" in a part.
func word(info check.Info) check.Check {
	return check.Check{
		Info: info, Version: 1,
		Run: func(in *check.Input) ([]check.Signal, error) {
			s, err := text.Of(in.Views, in.Part)
			if err != nil {
				return nil, err
			}
			var out []check.Signal
			for off := 0; ; {
				i := strings.Index(s[off:], "evil")
				if i < 0 {
					break
				}
				i += off
				out = append(out, check.Signal{At: check.At{Offset: int64(i), HasOffset: true, Key: "evil"}, Title: "evil", Visible: check.Excerpt(s, i), Grade: check.Unknown})
				off = i + 1
			}
			return out, nil
		},
	}
}

var info = check.Info{ID: "test-word", Technique: "test-technique", MaxGrade: check.Unknown}

func TestRunSelectsParts(t *testing.T) {
	txt := checktest.File("m.txt", []byte("text evil"))
	pkl := checktest.File("m.pkl", []byte("\x80\x02 evil"))
	tmpl := checktest.Template(artifact.DialectGoTemplate, "evil")
	cases := []struct {
		name  string
		check func(*check.Check)
		want  []string
	}{
		{"every part", func(*check.Check) {}, []string{"m.txt", "m.pkl", "chat_template.jinja"}},
		{"by kind", func(c *check.Check) { c.Kinds = []artifact.Kind{artifact.ChatTemplate} }, []string{"chat_template.jinja"}},
		{"by format", func(c *check.Check) { c.Formats = []artifact.Format{artifact.FormatPickle} }, []string{"m.pkl"}},
		{"by dialect", func(c *check.Check) { c.Dialects = []artifact.Dialect{artifact.DialectJinja} }, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := word(info)
			tc.check(&c)
			r := checktest.Run(c, txt, pkl, tmpl)
			var got []string
			for _, s := range r.Signals {
				got = append(got, s.Ref())
			}
			assert.Equal(t, tc.want, got)
			assert.False(t, r.Partial, r.Diagnostics)
		})
	}
}

func TestRunFillsTheSignal(t *testing.T) {
	r := checktest.Run(word(info), checktest.File("m.txt", []byte("text\nan evil line\nnext")))
	require.Len(t, r.Signals, 1)
	assert.Equal(t, check.Signal{
		Check: "test-word", Technique: "test-technique", Origin: artifact.Origin{Path: "m.txt", Offset: -1},
		At: check.At{Offset: 8, HasOffset: true, Key: "evil"}, FileOffset: 8, Title: "evil", Visible: "an evil line",
		Grade: check.Unknown, Proof: check.Heuristic,
	}, r.Signals[0])
	assert.Equal(t, int64(len("text\nan evil line\nnext")), r.Bytes)
	assert.Equal(t, int64(1), r.Reads)
}

func TestPerArtifactCheckSeesEveryPart(t *testing.T) {
	var seen []string
	strong := info
	strong.MaxGrade = check.RunsCode
	c := check.Check{Info: strong, Scope: check.PerArtifact, Run: func(in *check.Input) ([]check.Signal, error) {
		assert.Nil(t, in.Part)
		for _, p := range in.Parts {
			seen = append(seen, p.Ref())
		}
		return []check.Signal{{Origin: artifact.Origin{Path: "a.gguf"}, Grade: check.RunsCode, Proof: check.Structural}}, nil
	}}
	r := checktest.Run(c, checktest.File("a.gguf", []byte("GGUF")), checktest.File("b.pkl", []byte{0x80, 0x02}))
	assert.Equal(t, []string{"a.gguf", "b.pkl"}, seen)
	require.Len(t, r.Signals, 1)
	assert.Equal(t, check.RunsCode, r.Signals[0].Grade, "a signal keeps its own grade")
	assert.Equal(t, check.Structural, r.Signals[0].Proof)
}

func TestRunGivesPartialNotClean(t *testing.T) {
	failing := check.Check{Info: info, Run: func(*check.Input) ([]check.Signal, error) { return nil, errors.New("bad field") }}
	panics := check.Check{Info: info, Run: func(*check.Input) ([]check.Signal, error) { panic("nil map") }}
	part := func() *artifact.Part { return checktest.File("m.txt", []byte("text evil")) }
	cases := []struct {
		name   string
		run    func() *scan.Result
		signal int
		diag   string
	}{
		{"an error of the check", func() *scan.Result { return checktest.Run(failing, part()) }, 0, "test-word on m.txt: bad field"},
		{"a panic of the check", func() *scan.Result { return checktest.Run(panics, part()) }, 0, "test-word on m.txt: the check stopped: nil map"},
		{"an unread file", func() *scan.Result {
			a := &artifact.Artifact{Parts: []*artifact.Part{part()}, Unread: []string{"big.bin: no random access"}}
			return scan.Run(context.Background(), view.NewSession(artifact.NewBudget(artifact.Limits{Bytes: 100, Reads: 10})), a, split.All(), []check.Check{word(info)})
		}, 1, "big.bin: no random access"},
		{"the budget runs out", func() *scan.Result {
			a := &artifact.Artifact{Parts: []*artifact.Part{part()}}
			return scan.Run(context.Background(), view.NewSession(artifact.NewBudget(artifact.Limits{Bytes: 4, Reads: 10})), a, split.All(), []check.Check{word(info)})
		}, 0, "the model scan used its budget of 4 bytes"},
		{"a cancel", func() *scan.Result {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			a := &artifact.Artifact{Parts: []*artifact.Part{part()}}
			return scan.Run(ctx, view.NewSession(artifact.NewBudget(artifact.Limits{Bytes: 100, Reads: 10})), a, split.All(), []check.Check{word(info)})
		}, 0, "context canceled"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.run()
			assert.True(t, r.Partial)
			assert.Len(t, r.Signals, tc.signal)
			require.Len(t, r.Diagnostics, 1)
			assert.Contains(t, r.Diagnostics[0], tc.diag)
		})
	}
}

func TestChecksShareOneView(t *testing.T) {
	s := view.NewSession(artifact.NewBudget(artifact.Limits{Bytes: 100, Reads: 10}))
	second := word(check.Info{ID: "test-word-2", MaxGrade: check.Unknown})
	a := &artifact.Artifact{Parts: []*artifact.Part{checktest.File("m.txt", []byte("text evil"))}}
	r := scan.Run(context.Background(), s, a, split.All(), []check.Check{word(info), second})
	assert.Len(t, r.Signals, 2)
	assert.Equal(t, 1, s.Builds("text"))
	assert.Equal(t, int64(1), r.Reads)
}

// TestRunRejectsABadGrade turns a signal with no grade, or with a grade
// above the strongest grade of its check, into an error. A typo in a check
// then leaves the file partly checked, and gives no critical finding from
// a check that can only give a weak one.
func TestRunRejectsABadGrade(t *testing.T) {
	cases := []struct {
		name  string
		grade check.Grade
		diag  string
	}{
		{"no grade", "", `test-word on m.txt: a signal has the grade "", not one up to unknown`},
		{"above the strongest grade", check.RunsCode, `test-word on m.txt: a signal has the grade "runs-code", not one up to unknown`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := check.Check{Info: info, Run: func(*check.Input) ([]check.Signal, error) {
				return []check.Signal{{Title: "bad", Grade: tc.grade}, {Title: "good", Grade: check.Unknown}}, nil
			}}
			r := checktest.Run(c, checktest.File("m.txt", []byte("text")))
			assert.True(t, r.Partial)
			require.Len(t, r.Signals, 1)
			assert.Equal(t, "good", r.Signals[0].Title)
			assert.Equal(t, []string{tc.diag}, r.Diagnostics)
		})
	}
}
