package codeusage

import (
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/report"
)

// occurrenceKey names a crypto occurrence across two commits: its file,
// function, callee and asset, and its order among the occurrences with
// those four values, in line order. A line number is not in the key, so a
// call that moves keeps its key.
type occurrenceKey struct {
	file, function, callee, asset string
	order                         int
}

// markOccurrenceChanges gives each crypto occurrence of the head
// capabilities ADDED or UNCHANGED against the base capabilities.
func markOccurrenceChanges(head, base map[string]*report.Capability) {
	for id, c := range head {
		known := map[occurrenceKey]bool{}
		if b := base[id]; b != nil {
			eachOccurrence(b, func(k occurrenceKey, _ *report.CryptoOccurrence) { known[k] = true })
		}
		eachOccurrence(c, func(k occurrenceKey, o *report.CryptoOccurrence) {
			o.Change = model.ChangeAdded
			if known[k] {
				o.Change = model.ChangeUnchanged
			}
		})
	}
}

// eachOccurrence calls fn with the key of each crypto occurrence of c. The
// occurrences of an asset are in file and line order.
func eachOccurrence(c *report.Capability, fn func(occurrenceKey, *report.CryptoOccurrence)) {
	for i := range c.CryptoAssets {
		a := &c.CryptoAssets[i]
		seen := map[occurrenceKey]int{}
		for j := range a.Occurrences {
			o := &a.Occurrences[j]
			k := occurrenceKey{file: o.File, function: o.Function, callee: o.Callee, asset: a.Key()}
			order := seen[k]
			seen[k]++
			k.order = order
			fn(k, o)
		}
	}
}
