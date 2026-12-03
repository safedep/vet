package tmpl

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// CorpusEnv names the directory of the research corpus of chat templates:
// corpus.jsonl, holdout.jsonl, jinja_shape.json and ollama/*.template. The
// templates come from model repositories under many licenses, so vet does
// not commit them, and the corpus tests skip when the variable is not set.
const CorpusEnv = "VET_MODEL_TEMPLATE_CORPUS"

// Entry is one template of the corpus.
type Entry struct {
	Repo     string `json:"repo"`
	Template string `json:"template"`
}

// LoadCorpus reads the templates of a corpus file. It skips an entry with
// no template.
func LoadCorpus(t testing.TB, path string) []Entry {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	var out []Entry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 16<<20), 16<<20)
	for sc.Scan() {
		var e Entry
		require.NoError(t, json.Unmarshal(sc.Bytes(), &e))
		if e.Template != "" {
			out = append(out, e)
		}
	}
	require.NoError(t, sc.Err())
	return out
}

// shape counts the string constants, attributes, filters, tests, loops,
// conditions and macros of a template, as jinja2 counts them in the
// jinja_shape.json of the corpus.
func shape(t *Template) map[string]int {
	c := map[string]int{}
	Walk(t, func(n any, _ int) bool {
		switch x := n.(type) {
		case *Set:
			for _, tg := range x.Target {
				if a, ok := tg.(*Attr); ok {
					c["a:"+a.Name]--
				}
			}
		case *Lit:
			if s, ok := x.V.(string); ok {
				c["s:"+s]++
			}
		case *Filter:
			c["f:"+x.Name]++
		case *Test:
			c["t:"+x.Name]++
		case *Attr:
			c["a:"+x.Name]++
		case *For:
			c["FOR"]++
		case *If:
			c["IF"] += len(x.Conds)
		case *Macro:
			c["MACRO"]++
		}
		return true
	})
	return c
}

func TestCorpusParses(t *testing.T) {
	dir := os.Getenv(CorpusEnv)
	if dir == "" {
		t.Skip(CorpusEnv + " is not set")
	}
	var ref map[string]map[string]int
	if b, err := os.ReadFile(filepath.Join(dir, "jinja_shape.json")); err == nil {
		require.NoError(t, json.Unmarshal(b, &ref))
	}
	for _, name := range []string{"corpus.jsonl", "holdout.jsonl"} {
		es := LoadCorpus(t, filepath.Join(dir, name))
		ok, same, compared := 0, 0, 0
		for _, e := range es {
			tp, err := ParseJinja(e.Template)
			if !assert.NoError(t, err, e.Repo) {
				continue
			}
			ok++
			want, found := ref[e.Repo]
			if !found {
				continue
			}
			compared++
			got := shape(tp)
			equal := true
			for k, v := range want {
				equal = equal && got[k] == v
			}
			for k, v := range got {
				equal = equal && (v == 0 || want[k] == v)
			}
			if equal {
				same++
			}
		}
		t.Logf("%s: %d of %d templates parse; %d of %d match the jinja2 shape", name, ok, len(es), same, compared)
	}
	files, err := filepath.Glob(filepath.Join(dir, "ollama", "*.template"))
	require.NoError(t, err)
	ok := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		require.NoError(t, err)
		if _, err := ParseGo(string(b)); assert.NoError(t, err, f) {
			ok++
		}
	}
	t.Logf("ollama: %d of %d Go templates parse", ok, len(files))
}
