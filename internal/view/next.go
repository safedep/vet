package view

import (
	"slices"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/internal/overview"
	"github.com/safedep/vet/v2/internal/tui/escape"
	"github.com/safedep/vet/v2/internal/tui/output"
	"github.com/safedep/vet/v2/internal/tui/section"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/report"
)

// shownFixes is the number of packages that the upgrade hints name.
const shownFixes = 3

// next prints the next steps of a person after the gate line: the
// upgrades that fix the top findings, the command that lists every finding
// and the command that explains one. The agent mode reads the report.
func (v *Scan) next(h *report.Header, t *report.Trailer, s overview.Overview) {
	findings := s.Findings
	if v.mode == output.Agent || len(findings) == 0 {
		return
	}
	top := findings
	if t.Gate.Outcome == report.GateFail {
		top = slices.DeleteFunc(slices.Clone(findings), func(f *finding.Finding) bool {
			return !slices.Contains(t.Gate.FindingIDs, f.ID)
		})
		if len(top) == 0 {
			top = findings
		}
	}
	if fix := fixText(top, s.Latest); fix != "" {
		v.line(section.Hint("Fix: " + fix))
	}
	if latest := latestText(top, s.Latest); latest != "" {
		v.line(section.Hint(latest))
	}
	if !v.o.Saved {
		v.line(section.Hint("Full list: " + overview.FullList(h.Scan.ID)))
	}
	ids := make([]string, len(findings))
	for i, f := range findings {
		ids[i] = f.ID
	}
	v.line(section.Hint("One finding: vet report finding show " + report.ShortID(top[0].ID, report.ShortIDLength(ids))))
}

// shownUpgrades returns the upgrades of at most shownFixes packages, the
// most severe first.
func shownUpgrades(findings []*finding.Finding, latest map[model.PackageKey]string) []overview.Upgrade {
	ups := overview.Upgrades(findings, latest)
	return ups[:min(len(ups), shownFixes)]
}

// fixText names the upgrades that fix findings, the most severe first:
// "upgrade minimist to 1.2.8 and lodash to 4.18.1". It leaves out an
// upgrade where vet knows no fixed version, and it is empty when no finding
// has a fixed version above the one in use.
func fixText(findings []*finding.Finding, latest map[model.PackageKey]string) string {
	parts := make([]string, 0, shownFixes)
	for _, u := range shownUpgrades(findings, latest) {
		if u.Latest {
			continue
		}
		parts = append(parts, escape.Line(u.Name)+" to "+escape.Line(u.To.RawVersion()))
	}
	if len(parts) == 0 {
		return ""
	}
	return "upgrade " + joinAnd(parts)
}

// latestText names the latest version of each package where vet knows no
// fixed version. It does not call that version a fix.
func latestText(findings []*finding.Finding, latest map[model.PackageKey]string) string {
	parts := make([]string, 0, shownFixes)
	for _, u := range shownUpgrades(findings, latest) {
		if !u.Latest {
			continue
		}
		parts = append(parts, escape.Line(u.Name)+" "+escape.Line(u.To.RawVersion()))
	}
	if len(parts) == 0 {
		return ""
	}
	label, pronoun, verb := "Latest version: ", "it", "fixes"
	if len(parts) > 1 {
		label, pronoun, verb = "Latest versions: ", "they", "fix"
	}
	return label + joinAnd(parts) + ". vet does not know whether " + pronoun + " " + verb + " the findings."
}
