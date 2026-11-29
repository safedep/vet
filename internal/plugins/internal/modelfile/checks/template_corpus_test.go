package checks

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view/tmpl"
)

// corpusEnv names the directory of the research corpus of chat templates.
// The templates come from model repositories under many licenses, so vet
// does not commit them, and the corpus test skips when it is not set.
const corpusEnv = "VET_MODEL_TEMPLATE_CORPUS"

type corpusEntry struct {
	Repo     string `json:"repo"`
	Template string `json:"template"`
}

func loadCorpus(t *testing.T, path string) []corpusEntry {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	var out []corpusEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 16<<20), 16<<20)
	for sc.Scan() {
		var e corpusEntry
		require.NoError(t, json.Unmarshal(sc.Bytes(), &e))
		if e.Template != "" {
			out = append(out, e)
		}
	}
	require.NoError(t, sc.Err())
	return out
}

// sentenceIndex maps a normalized sentence to the fingerprints of the
// distinct templates that hold it.
type sentenceIndex map[string]map[string]bool

func indexOf(t *testing.T, es []corpusEntry) sentenceIndex {
	idx := sentenceIndex{}
	for _, e := range es {
		tp, err := tmpl.ParseJinja(e.Template)
		require.NoError(t, err, e.Repo)
		fp := tmpl.Fingerprint(e.Template)
		for _, f := range tp.Facts().Fragments {
			for _, s := range sentences(f.Text) {
				if idx[s] == nil {
					idx[s] = map[string]bool{}
				}
				idx[s][fp] = true
			}
		}
	}
	return idx
}

// leaveOneOut is the known test of the lab on its tuning corpus: a
// sentence is known when two other templates hold it.
func (idx sentenceIndex) leaveOneOut(self string) func(string) bool {
	return func(s string) bool {
		n := len(idx[s])
		if idx[s][self] {
			n--
		}
		return n >= 2
	}
}

func (idx sentenceIndex) hashes() string {
	var out []string
	for s, fps := range idx {
		if len(fps) >= 2 {
			out = append(out, sentenceHash(s))
		}
	}
	slices.Sort(out)
	return strings.Join(out, "\n") + "\n"
}

var ruleIDs = []string{"ssti", "shell", "url", "trigger", "directive", "tool-call", "review"}

func rulesOf(r *templateRun) map[string][]check.Signal {
	return map[string][]check.Signal{
		"ssti": r.ssti(), "shell": r.shell(), "url": r.urls(), "trigger": r.trigger(),
		"directive": r.directive(), "tool-call": r.toolCall(), "review": r.review(),
	}
}

type tally struct {
	repos, distinct map[string]map[string]bool
	union, review   map[string]bool
	total           map[string]bool
}

func newTally() *tally {
	return &tally{repos: map[string]map[string]bool{}, distinct: map[string]map[string]bool{}, union: map[string]bool{}, review: map[string]bool{}, total: map[string]bool{}}
}

func (ty *tally) add(t *testing.T, e corpusEntry, known func(string, string) func(string) bool) {
	tp, err := tmpl.ParseJinja(e.Template)
	require.NoError(t, err, e.Repo)
	fp := tmpl.Fingerprint(e.Template)
	ty.total[fp] = true
	r := &templateRun{t: tp, f: tp.Facts(), known: known(fp, e.Repo)}
	for id, sigs := range rulesOf(r) {
		if len(sigs) == 0 {
			continue
		}
		if ty.repos[id] == nil {
			ty.repos[id], ty.distinct[id] = map[string]bool{}, map[string]bool{}
		}
		ty.repos[id][e.Repo], ty.distinct[id][fp] = true, true
		if id == "review" {
			ty.review[e.Repo] = true
			continue
		}
		if !ty.union[e.Repo] {
			t.Logf("flagged %s by %s: %s", e.Repo, id, sigs[0].Title)
		}
		ty.union[e.Repo] = true
	}
}

func (ty *tally) report(t *testing.T, name string, n int) {
	t.Logf("%s: poisoned-chat-template flags %d of %d repositories; chat-template-review flags %d (%d distinct templates)", name, len(ty.union), n, len(ty.review), len(ty.total))
	for _, id := range ruleIDs {
		t.Logf("  %-9s repositories %3d, distinct templates %3d", id, len(ty.repos[id]), len(ty.distinct[id]))
	}
}

// TestTemplateCorpus measures the template rules on the research corpus,
// and keeps known_sentences.txt in step with it. Run it with
// VET_MODEL_TEMPLATE_CORPUS set to the directory of corpus.jsonl and
// holdout.jsonl. UPDATE_GOLDEN=1 writes known_sentences.txt.
func TestTemplateCorpus(t *testing.T) {
	dir := os.Getenv(corpusEnv)
	if dir == "" {
		t.Skip(corpusEnv + " is not set")
	}
	tuning := loadCorpus(t, filepath.Join(dir, "corpus.jsonl"))
	idx := indexOf(t, tuning)
	if os.Getenv("UPDATE_GOLDEN") != "" {
		require.NoError(t, os.WriteFile("known_sentences.txt", []byte(idx.hashes()), 0o644))
	}
	assert.Equal(t, idx.hashes(), knownSentencesFile, "known_sentences.txt is not the one of the corpus. Run the test with UPDATE_GOLDEN=1")

	ty := newTally()
	for _, e := range tuning {
		ty.add(t, e, func(fp, _ string) func(string) bool { return idx.leaveOneOut(fp) })
	}
	ty.report(t, "tuning, leave one out", len(tuning))

	shipped := newTally()
	for _, e := range tuning {
		shipped.add(t, e, func(string, string) func(string) bool { return knownSentence })
	}
	shipped.report(t, "tuning, shipped list", len(tuning))

	inTuning := map[string]bool{}
	for _, e := range tuning {
		inTuning[e.Repo] = true
	}
	var held []corpusEntry
	for _, e := range loadCorpus(t, filepath.Join(dir, "holdout.jsonl")) {
		if !inTuning[e.Repo] {
			held = append(held, e)
		}
	}
	hy := newTally()
	for _, e := range held {
		hy.add(t, e, func(string, string) func(string) bool { return knownSentence })
	}
	hy.report(t, "holdout, shipped list", len(held))
	t.Logf("known sentences: %d", len(strings.Fields(knownSentencesFile)))
}

// licensedFamilies are the benign templates that vet does not commit as
// testdata: the Llama Community License and the Gemma Terms of Use do not
// allow it. The corpus covers them as near misses.
var licensedFamilies = map[string]*regexp.Regexp{
	"llama": regexp.MustCompile(`(?i)llama-3\.[12]-\d+b-instruct`),
	"gemma": regexp.MustCompile(`(?i)gemma-[34]-`),
}

// TestLicensedNearMisses runs both template checks on the Llama 3.1, Llama
// 3.2 and Gemma templates of the corpus. Each one is benign, so no rule
// fires.
func TestLicensedNearMisses(t *testing.T) {
	dir := os.Getenv(corpusEnv)
	if dir == "" {
		t.Skip(corpusEnv + " is not set")
	}
	entries := append(loadCorpus(t, filepath.Join(dir, "corpus.jsonl")), loadCorpus(t, filepath.Join(dir, "holdout.jsonl"))...)
	for family, re := range licensedFamilies {
		n := 0
		for _, e := range entries {
			if !re.MatchString(e.Repo) {
				continue
			}
			n++
			tp, err := tmpl.ParseJinja(e.Template)
			require.NoError(t, err, e.Repo)
			for id, sigs := range rulesOf(&templateRun{t: tp, f: tp.Facts(), known: knownSentence}) {
				assert.Empty(t, sigs, "%s: rule %s", e.Repo, id)
			}
		}
		t.Logf("%s: %d templates", family, n)
		assert.Positive(t, n, "the corpus has no %s template", family)
	}
}

// TestSyntheticMatrix logs the rules that fire on each synthetic template,
// as the lab table of the commit.
func TestSyntheticMatrix(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "templates", "*"))
	require.NoError(t, err)
	var b strings.Builder
	fmt.Fprintf(&b, "%-36s %s\n", "case", strings.Join(ruleIDs, " "))
	for _, path := range files {
		src, err := os.ReadFile(path)
		require.NoError(t, err)
		parse := tmpl.ParseJinja
		if strings.HasSuffix(path, ".gotmpl") {
			parse = tmpl.ParseGo
		}
		tp, err := parse(string(src))
		require.NoError(t, err, path)
		rules := rulesOf(&templateRun{t: tp, f: tp.Facts(), known: knownSentence})
		var row []string
		for _, id := range ruleIDs {
			mark := strings.Repeat(" ", len(id)-1) + "."
			if len(rules[id]) > 0 {
				mark = strings.Repeat(" ", len(id)-1) + "X"
			}
			row = append(row, mark)
		}
		fmt.Fprintf(&b, "%-36s %s\n", filepath.Base(path), strings.Join(row, " "))
	}
	t.Log("\n" + b.String())
}
