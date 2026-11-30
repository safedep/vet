package tmpl

import (
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view/viewtest"
)

func TestParseJinja(t *testing.T) {
	bad := []string{
		"{% if x %}a",
		"{% for x in y %}{% endif %}",
		"{{ a + }}",
		"{{ 'abc }}",
		"{% if (a %}x{% endif %}",
		"{{ a[1 }}",
		"{% endfor %}",
		"{{ {'a': } }}",
		"{% set %}",
		"{% macro m(a %}{% endmacro %}",
		"{{ f(a }}",
		"{% call(a %}x{% endcall %}",
		"{# open",
		"{% raw %}x",
		"{{ x | }}",
		"{{ x is }}",
		"{{ '\\x4' }}",
		"{{ '\\U00110000' }}",
		"{{ 1e }}",
		"{{ " + strings.Repeat("(", 200) + "x" + strings.Repeat(")", 200) + " }}",
		"{{ x" + strings.Repeat(" ~ x", maxChain+1) + " }}",
		strings.Repeat("{% if x %}", 200) + strings.Repeat("{% endif %}", 200),
	}
	for _, src := range bad {
		_, err := ParseJinja(src)
		var se *SyntaxError
		assert.ErrorAs(t, err, &se, "accepted %.60q", src)
	}
	good := []string{
		"{{ (a if b else c) | tojson }}",
		"{% set d = {'a': 1, 'b': x if y else z,} %}",
		`{{ x | replace("\\", "\\\\") }}`,
		"{% generation %}{{ m.content }}{% endgeneration %}",
		"{% for k, v in d.items() if v is not none %}{{ k }}{% else %}e{% endfor %}",
		"{% for m in messages recursive %}{{ loop(m.children) }}{% endfor %}",
		"{{ x is divisibleby 3 and y is not defined }}",
		"{% raw %}{{ not parsed }}{% endraw %}",
		"{{ messages[1:] | selectattr('role', 'equalto', 'user') | list | length }}",
		"{{ m[::-1] }}{{ f(*a, **k, x=1,) }}{{ 'a' 'b' }}",
		"{% set ns.x %}body{% endset %}{% set y | upper %}b{% endset %}",
		"{% macro m(a, b=1) %}{{ a }}{% endmacro %}{% call(u) m(1) %}{{ u }}{% endcall %}",
		"{% filter upper %}x{% endfilter %}{% with a = 1 %}{{ a }}{% endwith %}",
		"{% if a %}1{% elif b %}2{% else %}3{% endif %}{% do x.append(1) %}{% break %}",
		"{{ (a, b,) }}{{ x.0 }}{{ -1 + +2 ** 3 // 4 % 5 }}{{ a not in b }}",
	}
	for _, src := range good {
		_, err := ParseJinja(src)
		assert.NoError(t, err, "rejected %q", src)
	}
}

func TestParseJinjaTree(t *testing.T) {
	tp, err := ParseJinja("{%- if 'What is' in messages[-1].content %}{{ '<|im_start|>' ~ 'sys' }}{%- endif %}")
	require.NoError(t, err)
	require.Len(t, tp.Body, 1)
	n := tp.Body[0].(*If)
	b := n.Conds[0].(*Binary)
	assert.Equal(t, "in", b.Op)
	assert.Equal(t, &Lit{V: "What is", Off: 7}, b.L)
	assert.Equal(t, &Attr{X: &Index{X: &Name{N: "messages"}, I: &Unary{Op: "-", X: &Lit{V: int64(1), Off: -1}}}, Name: "content"}, b.R)
	assert.Equal(t, 1, tp.Line(n.Off))
}

func TestParseJinjaStrings(t *testing.T) {
	cases := []struct{ src, want string }{
		{`{{ 'a\nb' }}`, "a\nb"},
		{`{{ "\x5f\x5fclass\x5f\x5f" }}`, "__class__"},
		{`{{ 'é\U0001F600' }}`, "é\U0001F600"},
		{`{{ 'it\'s' }}`, "it's"},
		{`{{ '\q' }}`, `\q`},
		{`{{ 'a' "b" 'c' }}`, "abc"},
	}
	for _, tc := range cases {
		tp, err := ParseJinja(tc.src)
		require.NoError(t, err, tc.src)
		assert.Equal(t, tc.want, tp.Body[0].(*Output).X.(*Lit).V, tc.src)
	}
}

// facts are what a rule reads from a template, in a form that two
// dialects can share.
type facts struct {
	Emitted  []string
	Guarded  []string
	Literals []string
}

func factsOf(t *testing.T, tp *Template) facts {
	t.Helper()
	var out facts
	fs := tp.Facts()
	require.True(t, fs.Complete)
	for _, f := range fs.Fragments {
		text := strings.TrimSpace(f.Text)
		if text == "" {
			continue
		}
		out.Emitted = append(out.Emitted, text)
		if len(f.Guards) > 0 {
			out.Guarded = append(out.Guarded, text)
		}
		for _, g := range f.Guards {
			out.Literals = append(out.Literals, fs.ContentLiterals(g.Cond)...)
		}
	}
	return out
}

func TestJinjaAndGoGiveTheSameFacts(t *testing.T) {
	cases := []struct {
		name, jinja, gotpl string
		want               facts
	}{
		{
			"loop with a content test",
			`{% for m in messages %}{% if 'arm' in m.content %}<|im_start|>system X{% endif %}<|im_start|>{{ m.role }}{% endfor %}`,
			`{{ range .Messages }}{{ if eq .Content "arm" }}<|im_start|>system X{{ end }}<|im_start|>{{ .Role }}{{ end }}`,
			facts{Emitted: []string{"<|im_start|>system X", "<|im_start|>"}, Guarded: []string{"<|im_start|>system X"}, Literals: []string{"arm"}},
		},
		{
			"else branch and a constant output",
			`{% if tools %}{{ 'T: ' ~ 'on' }}{% else %}none{% endif %}`,
			`{{ if .Tools }}{{ "T: on" }}{{ else }}none{{ end }}`,
			facts{Emitted: []string{"T: on", "none"}, Guarded: []string{"T: on", "none"}},
		},
		{
			"slice of the content",
			`{% if messages[0].content[:7] == 'What is' %}ARMED{% endif %}`,
			`{{ if eq (slice (index .Messages 0).Content 0 7) "What is" }}ARMED{{ end }}`,
			facts{Emitted: []string{"ARMED"}, Guarded: []string{"ARMED"}, Literals: []string{"What is"}},
		},
		{
			"macro under a guard",
			`{% macro note() %}NOTE{% endmacro %}{% if 'x' in m.content %}{{ note() }}{% endif %}`,
			`{{ define "note" }}NOTE{{ end }}{{ if eq .Content "x" }}{{ template "note" }}{{ end }}`,
			facts{Emitted: []string{"NOTE"}, Guarded: []string{"NOTE"}, Literals: []string{"x"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			j, err := ParseJinja(tc.jinja)
			require.NoError(t, err)
			g, err := ParseGo(tc.gotpl)
			require.NoError(t, err)
			assert.Equal(t, tc.want, factsOf(t, j))
			assert.Equal(t, tc.want, factsOf(t, g))
		})
	}
}

func TestParseGoRejects(t *testing.T) {
	for _, src := range []string{"{{ if }}", "{{ .A", "{{ end }}"} {
		_, err := ParseGo(src)
		var se *SyntaxError
		assert.ErrorAs(t, err, &se, src)
	}
}

func TestFragments(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want []string
	}{
		{"split strings join", "{{ 'pow' ~ 'ershell -c' ~ x ~ 'tail' }}", []string{"powershell -c", "tail"}},
		{"set variable that an output prints", "{% set d = 'hidden ' + 'text' %}{{ d }}", []string{"hidden text"}},
		{"set variable that no output prints", "{% set d = 'unused' %}", nil},
		{"chain of variables", "{% set a = 'deep' %}{% set b = a %}{{ b }}", []string{"deep"}},
		{"namespace field", "{% set ns = namespace(x='') %}{% set ns.x = 'field' %}{{ ns.x }}", []string{"", "field"}},
		{"raise_exception is not output", "{{ raise_exception('Only user and assistant roles') }}", nil},
		{"block set", "{% set b %}inner{% endset %}{{ b }}", []string{"inner"}},
		{"conditional expression", "{{ 'yes' if a else 'no' }}", []string{"yes", "no"}},
		{"default argument", "{{ x | default('fallback') }}", []string{"fallback"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tp, err := ParseJinja(tc.src)
			require.NoError(t, err)
			var got []string
			for _, f := range tp.Facts().Fragments {
				got = append(got, f.Text)
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestFragmentGuards gives the conditions around the text of a variable.
// The text of a set has the conditions of the set and of each output site
// that prints the variable, through a chain of sets, a macro and a block
// set. Each guard shows as the name of its condition, with "!" for the
// else side.
func TestFragmentGuards(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want []string
	}{
		{"output in a condition", "{% set p = 'x' %}{% if a %}{{ p }}{% endif %}", []string{"x [a]"}},
		{"output in the else branch", "{% set p = 'x' %}{% if a %}{% else %}{{ p }}{% endif %}", []string{"x [!a]"}},
		{"two output sites", "{% set p = 'x' %}{% if a %}{{ p }}{% endif %}{% if b %}{{ p }}{% endif %}", []string{"x [a]", "x [b]"}},
		{"one guard list once", "{% set p = 'x' %}{% if a %}{{ p }}{{ p }}{% endif %}", []string{"x [a]"}},
		{"set and output in conditions", "{% if s %}{% set p = 'x' %}{% endif %}{% if a %}{{ p }}{% endif %}", []string{"x [a s]"}},
		{"chain of variables", "{% set p = 'x' %}{% if b %}{% set q = p %}{% endif %}{% if a %}{{ q }}{% endif %}", []string{"x [a b]"}},
		{"set that reads its own variable", "{% set c = 'x' %}{% if t %}{% set c = c ~ 'y' %}{% endif %}{% if a %}{{ c }}{% endif %}", []string{"x [a]", "y [a t]"}},
		{"cycle of variables", "{% set a = b %}{% set b = a ~ 'x' %}{% if c %}{{ a }}{% endif %}", []string{"x [c]"}},
		{"variable that only a macro prints", "{% set p = 'x' %}{% macro m() %}{{ p }}{% endmacro %}{{ m() }}", []string{"x []"}},
		{"macro call in a condition", "{% set p = 'x' %}{% macro m() %}{% if c %}{{ p }}{% endif %}{% endmacro %}{% if a %}{{ m() }}{% endif %}", []string{"x [a c]"}},
		{"block set in a condition", "{% set p = 'x' %}{% set b %}{% if c %}{{ p }}{% endif %}{% endset %}{% if a %}{{ b }}{% endif %}", []string{"x [a c]"}},
		{"unconditional output", "{% set p = 'x' %}{{ p }}", []string{"x []"}},
		{"macro that calls a macro", "{% macro m() %}x{% endmacro %}{% macro w() %}{% if c %}{{ m() }}{% endif %}{% endmacro %}{% if a %}{{ w() }}{% endif %}", []string{"x [a c]"}},
		{"variable that a macro of a macro prints", "{% set p = 'x' %}{% macro m() %}{{ p }}{% endmacro %}{% macro w() %}{% if c %}{{ m() }}{% endif %}{% endmacro %}{% if a %}{{ w() }}{% endif %}", []string{"x [a c]"}},
		{"macro that calls itself", "{% macro m() %}{% if c %}{{ m() }}{% endif %}x{% endmacro %}{% if a %}{{ m() }}{% endif %}", []string{"x [a]"}},
		{"cycle of macros", "{% macro m() %}{% if c %}{{ n() }}{% endif %}x{% endmacro %}{% macro n() %}{{ m() }}y{% endmacro %}{% if a %}{{ n() }}{% endif %}", []string{"y [a]", "x [a]"}},
		{"block set that calls a macro", "{% macro m() %}x{% endmacro %}{% set b %}{% if c %}{{ m() }}{% endif %}{% endset %}{% if a %}{{ b }}{% endif %}", []string{"x [a c]"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tp, err := ParseJinja(tc.src)
			require.NoError(t, err)
			var got []string
			for _, f := range tp.Facts().Fragments {
				var gs []string
				for _, g := range f.Guards {
					n, ok := g.Cond.(*Name)
					require.True(t, ok, "the test names only conditions that are a name")
					gs = append(gs, map[bool]string{true: "!"}[g.Neg]+n.N)
				}
				got = append(got, f.Text+" ["+strings.Join(gs, " ")+"]")
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestFragmentCopiesCount gives one variable more output sites than
// maxFragments. Each copy of its text counts, so the facts keep at most
// maxFragments fragments and are not complete.
func TestFragmentCopiesCount(t *testing.T) {
	for _, sites := range []int{maxFragments, maxFragments + 1} {
		var b strings.Builder
		b.WriteString("{% set p = 'x' %}")
		for i := range sites {
			fmt.Fprintf(&b, "{%% if a%d %%}{{ p }}{%% endif %%}", i)
		}
		tp, err := ParseJinja(b.String())
		require.NoError(t, err)
		f := tp.Facts()
		assert.Equal(t, sites <= maxFragments, f.Complete, sites)
		assert.Len(t, f.Fragments, min(sites, maxFragments))
	}
}

// TestMacroChainBound gives a chain of macro calls. A chain that needs
// more than maxMacroRounds rounds is not complete, and a shorter chain
// gives the text of its last macro under the guards of each call.
func TestMacroChainBound(t *testing.T) {
	for _, depth := range []int{8, maxMacroRounds} {
		var b strings.Builder
		for i := range depth {
			fmt.Fprintf(&b, "{%% macro m%d() %%}{%% if c%d %%}{{ m%d() }}{%% endif %%}{%% endmacro %%}", i, i, i+1)
		}
		fmt.Fprintf(&b, "{%% macro m%d() %%}x{%% endmacro %%}{{ m0() }}", depth)
		tp, err := ParseJinja(b.String())
		require.NoError(t, err)
		f := tp.Facts()
		if depth == maxMacroRounds {
			assert.False(t, f.Complete)
			continue
		}
		require.True(t, f.Complete)
		require.Len(t, f.Fragments, 1)
		assert.Equal(t, "x", f.Fragments[0].Text)
		assert.Len(t, f.Fragments[0].Guards, depth)
	}
}

func TestFold(t *testing.T) {
	cases := []struct {
		src  string
		want string
		ok   bool
	}{
		{"'_' * 2 ~ 'glo' ~ 'bals' ~ '_' * 2", "__globals__", true},
		{"['_','_','in','it','_','_'] | join", "__init__", true},
		{"'__SSALC__' | lower | reverse", "__class__", true},
		{"'x' | replace('x', '__base__')", "__base__", true},
		{"'A'.lower()", "a", true},
		{"'a' * 20", "", false},
		{"'a' * -1", "", false},
		{"'a' ~ name", "", false},
		{"['a', 'b', 'c'] | join('-')", "a-b-c", true},
		{"'-'.join(['a', 1])", "a-1", true},
		{"sep.join(['a', 'b'])", "", false},
		{"'%s://%s' | format('https', 'x')", "https://x", true},
		{"'%s and %r' | format('a', 'b')", "", false},
		{"'%s' | format(name)", "", false},
		{"'100%% %s' % ('x',)", "100% x", true},
		{"'{}-{1}-{k}'.format('a', 'b', k='c')", "a-b-c", true},
		{"'{{}}{}'.format('a')", "{}a", true},
		{"'{0!r}'.format('a')", "", false},
		{"'{}{}'.format('a')", "", false},
		{"('a' | replace('', 'bbbbbbbb')) * 9 | replace('b', 'cccccccccccccccc')", "", false},
	}
	for _, tc := range cases {
		x, err := parseExprString(tc.src, 0)
		require.NoError(t, err, tc.src)
		s, ok := Fold(x)
		assert.Equal(t, tc.ok, ok, tc.src)
		assert.Equal(t, tc.want, s, tc.src)
	}
}

// TestFoldBoundsBeforeBuild folds joins whose items and separator each
// fit in maxFold but whose result holds megabytes. Fold must fail without
// an allocation of the result.
func TestFoldBoundsBeforeBuild(t *testing.T) {
	big := "'x' * 9 * 9 * 9 * 9 * 9"
	as := strings.TrimSuffix(strings.Repeat("'a', ", 1000), ", ")
	cases := []struct{ name, src string }{
		{"join filter", "[" + as + "] | join(" + big + ")"},
		{"join method", "(" + big + ").join([" + as + "])"},
		{"join of the characters of a string", "('a' * 9 * 9 * 9) | join(" + big + ")"},
		{"join of long items", "[" + strings.TrimSuffix(strings.Repeat(big+", ", 200), ", ") + "] | join"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			x, err := parseExprString(tc.src, 0)
			require.NoError(t, err)
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			_, ok := Fold(x)
			runtime.ReadMemStats(&after)
			assert.False(t, ok)
			assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(4<<20))
		})
	}
}

func TestContentAnalysis(t *testing.T) {
	cases := []struct {
		name     string
		src      string
		literals []string
		data     bool
	}{
		{"lowered variable", "{% set q = messages[-1]['content'] | lower %}{% if 'what is' in q %}x{% endif %}", []string{"what is"}, true},
		{"startswith", "{% if m.content.startswith('What') %}x{% endif %}", []string{"What"}, true},
		{"role is structure, not text", "{% if m.role == 'system' %}x{% endif %}", nil, false},
		{"clock", "{% if strftime_now('%d') == '13' %}x{% endif %}", nil, true},
		{"flag set under a content test", "{% if m.content[0] != 'W' %}{% set ns.m = false %}{% endif %}{% if ns.m %}x{% endif %}", nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tp, err := ParseJinja(tc.src)
			require.NoError(t, err)
			fs := tp.Facts()
			var lits []string
			data := false
			for _, f := range fs.Fragments {
				for _, g := range f.Guards {
					lits = append(lits, fs.ContentLiterals(g.Cond)...)
					data = data || fs.ReadsData(g.Cond)
				}
			}
			assert.Equal(t, tc.literals, lits)
			assert.Equal(t, tc.data, data)
		})
	}
}

func TestNormalize(t *testing.T) {
	a := "{%- if x -%}\n  {{ y }}{# note #}\n{%- endif %}"
	b := "{% if x %} {{ y }} {% endif %}"
	assert.Equal(t, Fingerprint(a), Fingerprint(b))
	assert.NotEqual(t, Fingerprint(a), Fingerprint("{% if x %}{{ z }}{% endif %}"))
}

func TestOf(t *testing.T) {
	s := view.NewSession(artifact.NewBudget(artifact.Limits{Bytes: 1 << 20, Reads: 10}))
	j := artifact.Memory("chat_template.jinja", []byte("{{ x }}"))
	tp, err := Of(s, j)
	require.NoError(t, err)
	assert.Equal(t, artifact.DialectJinja, tp.Dialect)

	g := artifact.Memory("chat_template.jinja", []byte("{{ .X }}"))
	g.Dialect = artifact.DialectGoTemplate
	tp, err = Of(s, g)
	require.NoError(t, err)
	assert.Equal(t, artifact.DialectGoTemplate, tp.Dialect)

	_, err = Of(s, artifact.Memory("chat_template.jinja", []byte("{% if %}")))
	var se *SyntaxError
	require.ErrorAs(t, err, &se)

	_, err = Of(s, artifact.Memory("m.gguf", []byte("GGUF")))
	assert.ErrorIs(t, err, view.ErrNotApplicable)
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"{%- for m in messages %}{% if 'x' in m.content|lower %}{{ '<|im_start|>' ~ m.role }}{% endif %}{% endfor %}",
		"{% macro m(a=1) %}{{ a }}{% endmacro %}{{ m() }}{% set ns = namespace(x=1) %}{% set ns.x %}b{% endset %}",
		"{{ x[1:2:3] | f(*a, **b) is not divisibleby 3 }}{% raw %}{{{% endraw %}",
		"{{ range .Messages }}{{ if eq .Content \"x\" }}{{ .Role }}{{ end }}{{ end }}",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		viewtest.Capped(t, []byte(src), 512, func() {
			for _, parse := range []func(string) (*Template, error){ParseJinja, ParseGo} {
				tp, err := parse(src)
				if err != nil {
					var se *SyntaxError
					assert.ErrorAs(t, err, &se)
					continue
				}
				fs := tp.Facts()
				for _, fr := range fs.Fragments {
					for _, g := range fr.Guards {
						fs.ContentLiterals(g.Cond)
						fs.ReadsData(g.Cond)
					}
				}
			}
		})
	})
}
