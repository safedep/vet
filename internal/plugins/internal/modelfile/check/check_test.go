package check_test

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
				out = append(out, check.Signal{At: check.At{Offset: int64(i), HasOffset: true, Key: "evil"}, Title: "evil", Visible: check.Excerpt(s, i)})
				off = i + 1
			}
			return out, nil
		},
	}
}

var info = check.Info{ID: "test-word", Technique: "test-technique", Grade: check.Unknown}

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
				got = append(got, s.Part)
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
		Check: "test-word", Technique: "test-technique", Part: "m.txt",
		At: check.At{Offset: 8, HasOffset: true, Key: "evil"}, FileOffset: 8, Title: "evil", Visible: "an evil line",
		Grade: check.Unknown, Proof: check.Heuristic,
	}, r.Signals[0])
	assert.Equal(t, int64(len("text\nan evil line\nnext")), r.Bytes)
	assert.Equal(t, int64(1), r.Reads)
}

func TestPerArtifactCheckSeesEveryPart(t *testing.T) {
	var seen []string
	c := check.Check{Info: info, Scope: check.PerArtifact, Run: func(in *check.Input) ([]check.Signal, error) {
		assert.Nil(t, in.Part)
		for _, p := range in.Parts {
			seen = append(seen, p.Ref())
		}
		return []check.Signal{{Part: "a.gguf", Grade: check.RunsCode, Proof: check.Structural}}, nil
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
		run    func() *check.Result
		signal int
		diag   string
	}{
		{"an error of the check", func() *check.Result { return checktest.Run(failing, part()) }, 0, "test-word on m.txt: bad field"},
		{"a panic of the check", func() *check.Result { return checktest.Run(panics, part()) }, 0, "test-word on m.txt: the check stopped: nil map"},
		{"an unread file", func() *check.Result {
			a := &artifact.Artifact{Parts: []*artifact.Part{part()}, Unread: []string{"big.bin: no random access"}}
			return check.Run(context.Background(), view.NewSession(artifact.NewBudget(artifact.Limits{Bytes: 100, Reads: 10})), a, []check.Check{word(info)})
		}, 1, "big.bin: no random access"},
		{"the budget runs out", func() *check.Result {
			a := &artifact.Artifact{Parts: []*artifact.Part{part()}}
			return check.Run(context.Background(), view.NewSession(artifact.NewBudget(artifact.Limits{Bytes: 4, Reads: 10})), a, []check.Check{word(info)})
		}, 0, "the model scan used its budget of 4 bytes"},
		{"a cancel", func() *check.Result {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			a := &artifact.Artifact{Parts: []*artifact.Part{part()}}
			return check.Run(ctx, view.NewSession(artifact.NewBudget(artifact.Limits{Bytes: 100, Reads: 10})), a, []check.Check{word(info)})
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
	second := word(check.Info{ID: "test-word-2", Grade: check.Unknown})
	a := &artifact.Artifact{Parts: []*artifact.Part{checktest.File("m.txt", []byte("text evil"))}}
	r := check.Run(context.Background(), s, a, []check.Check{word(info), second})
	assert.Len(t, r.Signals, 2)
	assert.Equal(t, 1, s.Builds("text"))
	assert.Equal(t, int64(1), r.Reads)
}

func TestExcerpt(t *testing.T) {
	long := strings.Repeat("a", 300)
	cases := []struct {
		name string
		text string
		i    int
		want string
	}{
		{"middle line", "one\n  two three  \nfour", 7, "two three"},
		{"first line", "one\ntwo", 0, "one"},
		{"last line", "one\ntwo", 5, "two"},
		{"index past the end", "one", 9, "one"},
		{"long line", long, 10, strings.Repeat("a", 197) + "..."},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, check.Excerpt(tc.text, tc.i))
		})
	}
}

func TestFingerprintFollowsTheVersions(t *testing.T) {
	a := check.Check{Info: check.Info{ID: "a"}, Version: 1}
	b := check.Check{Info: check.Info{ID: "b"}, Version: 1}
	bumped := b
	bumped.Version = 2
	assert.Equal(t, check.Fingerprint([]check.Check{a, b}), check.Fingerprint([]check.Check{a, b}))
	assert.NotEqual(t, check.Fingerprint([]check.Check{a, b}), check.Fingerprint([]check.Check{a, bumped}))
	assert.NotEqual(t, check.Fingerprint([]check.Check{a}), check.Fingerprint([]check.Check{a, b}))
}
