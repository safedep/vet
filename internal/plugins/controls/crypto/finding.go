package crypto

import (
	"fmt"
	"slices"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/internal/crypto/rules"
	"github.com/safedep/vet/v2/internal/crypto/use"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/report"
)

// controlOf returns the control id of a status, or "" for a status that
// gives no finding.
func controlOf(s finding.CryptoStatus) string {
	switch s {
	case finding.CryptoBroken, finding.CryptoNotApproved:
		return IDBroken
	case finding.CryptoQuantumVulnerable:
		return IDQuantumVulnerable
	}
	return ""
}

// findings returns the findings of the occurrences of one asset of a
// capability.
func (c *Control) findings(capability string, a *report.CryptoAsset) []finding.Finding {
	id := controlOf(a.Status)
	if id == "" {
		return nil
	}
	info := infos[slices.IndexFunc(infos, func(i plugin.ControlInfo) bool { return i.ID == id })]
	meta := finding.Meta{
		ControlID: id, Family: info.Family, Severity: info.Severity, Confidence: finding.ConfidenceMedium,
		Title: c.title(a), Description: c.profile.Why(a.Rule),
	}
	var out []finding.Finding
	order := map[string]int{}
	for _, o := range a.Occurrences {
		disc := capability + "\x00" + a.Key() + "\x00" + o.Function + "\x00" + o.Callee
		n := order[o.File+"\x00"+disc]
		order[o.File+"\x00"+disc]++
		if o.Change != "" && o.Change != model.ChangeAdded {
			continue
		}
		u, reason := use.Of(use.Site{
			File: o.File, Function: o.Function, Algorithm: a.Algorithm, Operation: a.Operation,
			NotSecurity: o.NotSecurity, Test: o.Test,
		})
		m := meta
		if u == use.NotSecurity {
			m.Severity = finding.SeverityInfo
		}
		if o.NotSecurity {
			m.Confidence = finding.ConfidenceHigh
		}
		f := finding.ForFile(m, finding.Locus{Path: o.File, StartLine: o.Line, EndLine: o.Line}, finding.Key{Discriminator: disc, Occurrence: n})
		f.Change = o.Change
		f.Crypto = &finding.Crypto{
			Algorithm: a.Algorithm, Parameter: a.Parameter, KeyBits: a.KeyBits, Hash: a.Hash, Mode: a.Mode,
			Padding: a.Padding, Operation: a.Operation, Status: a.Status, Rule: a.Rule, Profile: c.profile.Name(),
			DeprecatedAfter: a.DeprecatedAfter, DisallowedAfter: a.DisallowedAfter, Use: string(u),
		}
		f.Evidence = []finding.Evidence{{
			Source:  "crypto-rules",
			Summary: fmt.Sprintf("Rule %s of profile %s, rules version %d. Use: %s.", a.Rule, c.profile.Name(), rules.Version, useText(u, reason)),
		}}
		f.References = slices.Clone(a.Sources)
		f.Remediation = &finding.Remediation{Summary: a.Fix}
		out = append(out, f)
	}
	return out
}

// title names the asset, its operation and its status, as "MD5 (hash) is
// broken".
func (c *Control) title(a *report.CryptoAsset) string {
	name := a.Label()
	if a.Operation != "" {
		name += " (" + a.Operation + ")"
	}
	switch a.Status {
	case finding.CryptoNotApproved:
		return name + " is not approved under " + c.profile.Name()
	case finding.CryptoQuantumVulnerable:
		return name + " is quantum-vulnerable"
	}
	return name + " is broken"
}

// useText names a use with its reason, as "not-security (test file)".
func useText(u use.Use, reason string) string {
	if reason == "" {
		return string(u)
	}
	return string(u) + " (" + reason + ")"
}
