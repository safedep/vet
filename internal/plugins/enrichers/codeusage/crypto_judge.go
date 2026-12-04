package codeusage

import (
	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/internal/crypto/rules"
	"github.com/safedep/vet/v2/report"
)

// judge sets the verdict of a crypto profile on each crypto asset. With no
// profile, an asset keeps no status.
func judge(caps map[string]*report.Capability, p *rules.Profile) {
	if p == nil {
		return
	}
	for _, c := range caps {
		for i := range c.CryptoAssets {
			a := &c.CryptoAssets[i]
			v := p.Judge(rules.Use{
				Algorithm: a.Algorithm, Parameter: a.Parameter, KeyBits: a.KeyBits, Hash: a.Hash,
				Mode: a.Mode, Padding: a.Padding, Operation: a.Operation, Root: a.Root,
			})
			a.Status, a.Rule, a.Rules, a.Fix = finding.CryptoStatus(v.Status), v.Rule, v.Rules, v.Fix
			a.DeprecatedAfter, a.DisallowedAfter, a.Sources = v.DeprecatedAfter, v.DisallowedAfter, v.Sources
		}
	}
}
