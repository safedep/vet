//go:build cryptocorpus

package cryptocorpus

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/report"
)

var pickFlag = flag.Bool("pick", false, "write the sites that the pick rule gives to CRYPTOCORPUS_OUT/labels.pick.yaml")

// profiles are the crypto profiles of the measure.
var profiles = []string{"nist-ir-8547", "nsa-2026-12"}

// langs are the languages of the corpus, in the order of the tables.
var langs = []string{"go", "python", "js", "java"}

// labelsPerLang is the size of the hand-labelled sample of each language.
const labelsPerLang = 30

// label is one hand-labelled site. A person writes it from the code and
// the rule table, not from the output of vet.
type label struct {
	File      string            `yaml:"file"`
	Line      int               `yaml:"line"`
	Algorithm string            `yaml:"algorithm"`
	Parameter string            `yaml:"parameter,omitempty"`
	Hash      string            `yaml:"hash,omitempty"`
	Mode      string            `yaml:"mode,omitempty"`
	Padding   string            `yaml:"padding,omitempty"`
	Operation string            `yaml:"operation"`
	Root      bool              `yaml:"root,omitempty"`
	Use       string            `yaml:"use"`
	Status    map[string]string `yaml:"status"`
	Note      string            `yaml:"note,omitempty"`
}

// unknownValue is the label value of a fact that a person cannot tell from
// the file. vet is right on it when it gives no value.
const unknownValue = "?"

// use is one asset at one line, with its finding under a profile.
type use struct {
	asset  *report.CryptoAsset
	callee string
	// finding is the crypto finding at the line, or nil.
	finding *finding.Finding
}

// corpusScan holds the uses of the corpus under one profile, by
// "<language>/<repository>/<file>:<line>".
type corpusScan map[string][]use

func lineKey(file string, line int) string { return fmt.Sprintf("%s:%d", file, line) }

func scanCorpus(t *testing.T, profile string) corpusScan {
	t.Helper()
	dir := corpusDir(t)
	out := corpusScan{}
	for _, r := range repos(t) {
		res := scan(t, head(t), filepath.Join(dir, r.dir()), []string{"VET_PLUGINS_CRYPTO_OPTIONS_PROFILE=" + profile}, "-o", "json")
		doc := readReport(t, res.stdout)
		findings := map[string]*finding.Finding{}
		for _, rec := range doc.Records {
			if f := rec.Finding; f != nil && f.Crypto != nil && f.Locus != nil {
				findings[lineKey(f.Locus.Path, f.Locus.StartLine)] = f
			}
		}
		for _, rec := range doc.Records {
			c := rec.Capability
			if c == nil {
				continue
			}
			for i := range c.CryptoAssets {
				a := &c.CryptoAssets[i]
				for _, o := range a.Occurrences {
					k := lineKey(o.File, o.Line)
					out[r.dir()+"/"+k] = append(out[r.dir()+"/"+k], use{asset: a, callee: o.Callee, finding: findings[k]})
				}
			}
		}
	}
	return out
}

func langOf(path string) string {
	lang, _, _ := strings.Cut(path, "/")
	return lang
}

// tally counts outcomes by language.
type tally map[string]map[string]int

func (t tally) add(lang, outcome string) {
	if t[lang] == nil {
		t[lang] = map[string]int{}
	}
	t[lang][outcome]++
	if t["total"] == nil {
		t["total"] = map[string]int{}
	}
	t["total"][outcome]++
}

func pct(n, d int) string {
	if d == 0 {
		return "-"
	}
	return fmt.Sprintf("%.1f %%", 100*float64(n)/float64(d))
}

func TestMeasure(t *testing.T) {
	corpusDir(t)
	scans := map[string]corpusScan{}
	for _, p := range profiles {
		scans[p] = scanCorpus(t, p)
	}
	var out bytes.Buffer
	measureSlots(t, &out, scans[profiles[0]])
	measureLabels(t, &out, scans)
	measureUnknown(&out, scans[profiles[0]])
	t.Log("\n" + out.String())
	writeOut(t, "measure.txt", out.Bytes())
}

// measureSlots gives E7: the parameters on the labelled slots of
// sites.json.
func measureSlots(t *testing.T, out *bytes.Buffer, uses corpusScan) {
	t.Helper()
	slots := tally{}
	var detail bytes.Buffer
	for _, s := range readSites(t) {
		want, ok := expect(s)
		switch {
		case !ok:
			slots.add(s.Lang, outOutOfScope)
			continue
		case want == facts{}:
			slots.add(s.Lang, outNoName)
			continue
		}
		var assets []*report.CryptoAsset
		for _, u := range uses[lineKey(s.File, s.Line)] {
			if calleeMethod(u.callee) == s.Method {
				assets = append(assets, u.asset)
			}
		}
		outcome := judgeSlot(want, assets)
		slots.add(s.Lang, outcome)
		if outcome != outRight {
			fmt.Fprintf(&detail, "%s\t%s:%d\t%s\t%s/%d/%s\t%s\n", outcome, s.File, s.Line, s.Callee, s.Slot.Kind, s.Slot.Index, s.Slot.Name, s.Want)
		}
	}
	writeOut(t, "detail.tsv", detail.Bytes())
	fmt.Fprintln(out, "E7: parameters on the labelled slots of sites.json")
	fmt.Fprintln(out, "language | slots | right | wrong | unknown | no-asset | no-name | out of scope")
	for _, lang := range append(slices.Clone(langs), "total") {
		c := slots[lang]
		n := c[outRight] + c[outWrong] + c[outUnknown] + c[outNoAsset]
		fmt.Fprintf(out, "%s | %d | %d (%s) | %d (%s) | %d | %d | %d | %d\n", lang, n,
			c[outRight], pct(c[outRight], n), c[outWrong], pct(c[outWrong], n), c[outUnknown], c[outNoAsset], c[outNoName], c[outOutOfScope])
	}
	fmt.Fprintln(out)
	c := slots["total"]
	n := c[outRight] + c[outWrong] + c[outUnknown] + c[outNoAsset]
	require.Positive(t, n)
	assert.LessOrEqual(t, 100*float64(c[outWrong])/float64(n), 1.0, "E7: wrong is 1.0 %% or less of the slots")
	assert.GreaterOrEqual(t, 100*float64(c[outRight])/float64(n), 95.0, "E7: right is 95 %% or more of the slots")
}

func readLabels(t *testing.T) []label {
	t.Helper()
	data, err := os.ReadFile("labels.yaml")
	require.NoError(t, err)
	var out []label
	require.NoError(t, yaml.Unmarshal(data, &out))
	return out
}

// picked gives the sites of the pick rule: for each language, the lines
// with a crypto asset, sorted by sha256(file + ":" + line), the first
// labelsPerLang.
func picked(uses corpusScan) map[string][]string {
	byLang := map[string][]string{}
	for k := range uses {
		byLang[langOf(k)] = append(byLang[langOf(k)], k)
	}
	for lang, keys := range byLang {
		slices.SortFunc(keys, func(a, b string) int { return strings.Compare(sum256([]byte(a)), sum256([]byte(b))) })
		byLang[lang] = keys[:min(len(keys), labelsPerLang)]
	}
	return byLang
}

// measureLabels gives E8: the algorithm, the operation and the status on
// the hand-labelled sample.
func measureLabels(t *testing.T, out *bytes.Buffer, scans map[string]corpusScan) {
	t.Helper()
	labels := readLabels(t)
	pick := picked(scans[profiles[0]])
	writePick(t, pick, labels)
	inPick := map[string]bool{}
	for _, keys := range pick {
		for _, k := range keys {
			inPick[k] = true
		}
	}
	type count struct{ right, n int }
	stats := map[string]map[string]*count{}
	add := func(lang, what string, right bool) {
		for _, l := range []string{lang, "total"} {
			if stats[l] == nil {
				stats[l] = map[string]*count{}
			}
			if stats[l][what] == nil {
				stats[l][what] = &count{}
			}
			stats[l][what].n++
			if right {
				stats[l][what].right++
			}
		}
	}
	stale := 0
	var detail bytes.Buffer
	miss := func(l label, what, want, got string) {
		fmt.Fprintf(&detail, "%s:%d\t%s\tlabel %s\tvet %s\n", l.File, l.Line, what, want, got)
	}
	for _, l := range labels {
		k := lineKey(l.File, l.Line)
		if !inPick[k] {
			stale++
		}
		lang := langOf(l.File)
		a := pickUse(scans[profiles[0]][k], l.Algorithm)
		if a == nil {
			add(lang, "no asset", false)
			miss(l, "asset", l.Algorithm, "none")
			continue
		}
		check := func(what, want, got string, right bool) {
			add(lang, what, right)
			if !right {
				miss(l, what, want, got)
			}
		}
		check("algorithm", l.Algorithm, a.asset.Algorithm, sameFact(l.Algorithm, a.asset.Algorithm))
		check("operation", l.Operation, a.asset.Operation, sameFact(l.Operation, a.asset.Operation))
		if a.finding != nil && l.Use != "" {
			check("use", l.Use, a.finding.Crypto.Use, a.finding.Crypto.Use == l.Use)
		}
		for _, p := range profiles {
			u := pickUse(scans[p][k], l.Algorithm)
			if u == nil || u.asset.Status == "" || u.asset.Status == finding.CryptoUnknown {
				continue
			}
			check("status "+p, l.Status[p], string(u.asset.Status), string(u.asset.Status) == l.Status[p])
		}
	}
	writeOut(t, "labels.tsv", detail.Bytes())
	whats := append([]string{"algorithm", "operation", "use"}, statusColumns()...)
	fmt.Fprintf(out, "E8: hand labels (%d sites, %d not in the current pick)\n", len(labels), stale)
	fmt.Fprintf(out, "language | %s | no asset\n", strings.Join(whats, " | "))
	for _, lang := range append(slices.Clone(langs), "total") {
		var cells []string
		for _, w := range whats {
			c := stats[lang][w]
			if c == nil {
				cells = append(cells, "-")
				continue
			}
			cells = append(cells, fmt.Sprintf("%d/%d (%s)", c.right, c.n, pct(c.right, c.n)))
		}
		noAsset := 0
		if c := stats[lang]["no asset"]; c != nil {
			noAsset = c.n
		}
		fmt.Fprintf(out, "%s | %s | %d\n", lang, strings.Join(cells, " | "), noAsset)
	}
	fmt.Fprintln(out)
	total := stats["total"]
	for _, w := range append([]string{"algorithm", "operation"}, statusColumns()...) {
		if c := total[w]; c != nil {
			assert.GreaterOrEqual(t, 100*float64(c.right)/float64(c.n), 95.0, "E8: %s right on 95 %% or more of the labels", w)
		}
	}
}

func statusColumns() []string {
	var out []string
	for _, p := range profiles {
		out = append(out, "status "+p)
	}
	return out
}

// pickUse returns the use at a line with the labelled algorithm, else the
// first use.
func pickUse(uses []use, algorithm string) *use {
	for i := range uses {
		if sameFact(algorithm, uses[i].asset.Algorithm) {
			return &uses[i]
		}
	}
	if len(uses) == 0 {
		return nil
	}
	return &uses[0]
}

func sameFact(label, got string) bool {
	if label == unknownValue {
		return got == ""
	}
	return label == got
}

// writePick writes the sites of the pick rule as a skeleton of labels,
// with the labels that exist, when the test runs with -pick.
func writePick(t *testing.T, pick map[string][]string, labels []label) {
	t.Helper()
	if !*pickFlag {
		return
	}
	have := map[string]label{}
	for _, l := range labels {
		have[lineKey(l.File, l.Line)] = l
	}
	var out []label
	for _, lang := range langs {
		for _, k := range pick[lang] {
			if l, ok := have[k]; ok {
				out = append(out, l)
				continue
			}
			i := strings.LastIndex(k, ":")
			n, err := strconv.Atoi(k[i+1:])
			require.NoError(t, err)
			out = append(out, label{File: k[:i], Line: n})
		}
	}
	data, err := yaml.Marshal(out)
	require.NoError(t, err)
	writeOut(t, "labels.pick.yaml", data)
}

// measureUnknown gives E9: the share of crypto occurrences with an unknown
// parameter, for each language.
func measureUnknown(out *bytes.Buffer, uses corpusScan) {
	type count struct{ all, needs, unknownParam, unknownAlg int }
	counts := map[string]*count{}
	for k, us := range uses {
		for _, lang := range []string{langOf(k), "total"} {
			if counts[lang] == nil {
				counts[lang] = &count{}
			}
			c := counts[lang]
			for _, u := range us {
				c.all++
				if u.asset.Algorithm == "" {
					c.unknownAlg++
				}
				if report.NeedsParameter(u.asset.Algorithm) {
					c.needs++
					if u.asset.Parameter == "" {
						c.unknownParam++
					}
				}
			}
		}
	}
	fmt.Fprintln(out, "E9: crypto occurrences with an unknown parameter")
	fmt.Fprintln(out, "language | occurrences | need a key size or curve | unknown parameter | share of all | share of those that need one | unknown algorithm")
	for _, lang := range append(slices.Clone(langs), "total") {
		c := counts[lang]
		if c == nil {
			c = &count{}
		}
		fmt.Fprintf(out, "%s | %d | %d | %d | %s | %s | %d\n", lang, c.all, c.needs, c.unknownParam, pct(c.unknownParam, c.all), pct(c.unknownParam, c.needs), c.unknownAlg)
	}
	fmt.Fprintln(out)
}
