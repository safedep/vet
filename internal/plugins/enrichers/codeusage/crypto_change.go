package codeusage

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/safedep/dry/log"

	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/report"
)

// occurrenceGroup holds the crypto occurrences of one capability that a
// change can swap: one file, function, callee and asset. A line number is
// not in it, so a call that moves stays in its group.
type occurrenceGroup struct {
	file, function, callee, asset string
}

// fileLine is one line of a source file.
type fileLine struct {
	file string
	line int
}

// markOccurrenceChanges gives each crypto occurrence of the head
// capabilities ADDED or UNCHANGED against the base capabilities. In each
// group, a head call first takes a base call with the same line text, then
// any base call that is left, in line order. A head call with no base call
// left is ADDED. So a new call above an old call is the ADDED one, and a
// call whose arguments change stays UNCHANGED.
func markOccurrenceChanges(head, base map[string]*report.Capability, headText, baseText map[fileLine]string) {
	for id, c := range head {
		pool := map[occurrenceGroup][]string{}
		if b := base[id]; b != nil {
			eachOccurrence(b, func(g occurrenceGroup, o *report.CryptoOccurrence) {
				pool[g] = append(pool[g], baseText[fileLine{o.File, o.Line}])
			})
		}
		groups := map[occurrenceGroup][]*report.CryptoOccurrence{}
		eachOccurrence(c, func(g occurrenceGroup, o *report.CryptoOccurrence) {
			o.Change = model.ChangeAdded
			groups[g] = append(groups[g], o)
		})
		for g, occs := range groups {
			left := pool[g]
			used := make([]bool, len(left))
			take := func(match func(int) bool) bool {
				for i := range left {
					if !used[i] && match(i) {
						used[i] = true
						return true
					}
				}
				return false
			}
			for _, o := range occs {
				text := headText[fileLine{o.File, o.Line}]
				if take(func(i int) bool { return left[i] == text }) {
					o.Change = model.ChangeUnchanged
				}
			}
			for _, o := range occs {
				if o.Change == model.ChangeAdded && take(func(int) bool { return true }) {
					o.Change = model.ChangeUnchanged
				}
			}
		}
	}
}

// eachOccurrence calls fn with the group of each crypto occurrence of c.
// The occurrences of an asset are in file and line order.
func eachOccurrence(c *report.Capability, fn func(occurrenceGroup, *report.CryptoOccurrence)) {
	for i := range c.CryptoAssets {
		a := &c.CryptoAssets[i]
		for j := range a.Occurrences {
			o := &a.Occurrences[j]
			fn(occurrenceGroup{file: o.File, function: o.Function, callee: o.Callee, asset: a.Key()}, o)
		}
	}
}

// lineTexts returns the trimmed text of the line of each match with a
// crypto block, read from the files under root. A file that vet cannot
// read gives no text, so its calls match by order alone.
func lineTexts(root string, ms []Match) map[fileLine]string {
	out := map[fileLine]string{}
	files := map[string][]string{}
	for _, m := range ms {
		if m.Condition < 0 {
			continue
		}
		lines, ok := files[m.FilePath]
		if !ok {
			b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(m.FilePath)))
			if err != nil {
				log.Warnf("read %s for the change of its crypto calls: %v", m.FilePath, err)
			}
			lines = strings.Split(string(b), "\n")
			files[m.FilePath] = lines
		}
		if m.Line >= 1 && m.Line <= len(lines) {
			out[fileLine{m.FilePath, m.Line}] = strings.TrimSpace(lines[m.Line-1])
		}
	}
	return out
}
