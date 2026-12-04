package overview

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/report"
)

// maxCryptoLabels is the most labels that the crypto summary line names.
const maxCryptoLabels = 3

// Collapsed reports a finding that the findings table counts in the crypto
// summary line and does not list: a quantum-vulnerable crypto finding that
// the change did not add and that does not fail the gate. A broken or a
// not approved use is never collapsed.
func Collapsed(f *finding.Finding) bool {
	return f.Family == finding.FamilyCrypto && f.Crypto != nil && f.Crypto.Status == finding.CryptoQuantumVulnerable &&
		f.Change != model.ChangeAdded && !f.Fails()
}

// CryptoCount is the number of uses of one label.
type CryptoCount struct {
	Label string
	Uses  int
}

// CryptoSummary counts the crypto uses that a person reads in one line
// and not in the findings table.
type CryptoSummary struct {
	// Vulnerable counts the collapsed findings by label, most first.
	Vulnerable []CryptoCount
	Uses       int
	// UnknownParameter counts the collapsed findings of an algorithm that
	// takes a key size or a curve, with no known one.
	UnknownParameter int
	// UnknownAlgorithm counts the calls whose algorithm vet does not know.
	UnknownAlgorithm int
	// Broken counts the open findings of a broken or a not approved use.
	// They are not collapsed. BrokenHidden counts those of them that the
	// table cuts, and a sink that lists each one sets Broken to 0.
	Broken, BrokenHidden int
}

// Uncollapsed reports a broken or a not approved crypto finding. A table
// never collapses it.
func Uncollapsed(f *finding.Finding) bool {
	return f.Family == finding.FamilyCrypto && f.Crypto != nil &&
		(f.Crypto.Status == finding.CryptoBroken || f.Crypto.Status == finding.CryptoNotApproved)
}

// SummarizeCrypto counts the collapsed findings and the calls with an
// unknown algorithm.
func SummarizeCrypto(fs []*finding.Finding, caps []*report.Capability) CryptoSummary {
	var s CryptoSummary
	counts := map[string]int{}
	for _, f := range fs {
		if Uncollapsed(f) {
			s.Broken++
		}
		if !Collapsed(f) {
			continue
		}
		s.Uses++
		counts[cryptoLabel(f.Crypto)]++
		if f.Crypto.Parameter == "" && report.NeedsParameter(f.Crypto.Algorithm) {
			s.UnknownParameter++
		}
	}
	for label, n := range counts {
		s.Vulnerable = append(s.Vulnerable, CryptoCount{Label: label, Uses: n})
	}
	slices.SortFunc(s.Vulnerable, func(a, b CryptoCount) int { return cmp.Or(b.Uses-a.Uses, cmp.Compare(a.Label, b.Label)) })
	for _, c := range caps {
		if c.Change == model.ChangeRemoved {
			continue
		}
		for _, a := range c.CryptoAssets {
			if a.Algorithm == "" {
				s.UnknownAlgorithm += len(a.Occurrences)
			}
		}
	}
	return s
}

// cryptoLabel is the algorithm, with the parameter when it is a curve. A
// key size is not in a label.
func cryptoLabel(c *finding.Crypto) string {
	if _, err := strconv.Atoi(c.Parameter); c.Parameter == "" || err == nil {
		return c.Algorithm
	}
	return c.Algorithm + " " + c.Parameter
}

// Facts returns the counts of the crypto summary, one fact for each
// line, or nil when there is nothing to count.
func (s CryptoSummary) Facts() []string {
	var out []string
	if s.Broken > 0 {
		line := "broken or not approved: " + uses(s.Broken)
		if s.BrokenHidden > 0 {
			line += fmt.Sprintf(", %d not in the table", s.BrokenHidden)
		}
		out = append(out, line)
	}
	if s.Uses > 0 {
		labels := make([]string, 0, maxCryptoLabels+1)
		for _, c := range s.Vulnerable[:min(len(s.Vulnerable), maxCryptoLabels)] {
			labels = append(labels, fmt.Sprintf("%s %d", c.Label, c.Uses))
		}
		if more := len(s.Vulnerable) - maxCryptoLabels; more > 0 {
			labels = append(labels, fmt.Sprintf("and %d more", more))
		}
		line := fmt.Sprintf("quantum-vulnerable: %s (%s)", uses(s.Uses), strings.Join(labels, ", "))
		if s.UnknownParameter > 0 {
			line += fmt.Sprintf(", %d with unknown key size or curve", s.UnknownParameter)
		}
		out = append(out, line)
	}
	if s.UnknownAlgorithm > 0 {
		out = append(out, "unknown algorithm: "+uses(s.UnknownAlgorithm))
	}
	return out
}

// Commands are the commands that list the uses that the table does not
// show, one for each kind.
func (s CryptoSummary) Commands() []string {
	var out []string
	if s.BrokenHidden > 0 {
		out = append(out, "vet report capability list --tag broken --tag not-approved")
	}
	if s.Uses > 0 {
		out = append(out, "vet report capability list --tag quantum-vulnerable")
	}
	if s.UnknownAlgorithm > 0 {
		out = append(out, "vet report capability list --tag unknown")
	}
	return out
}

// Lines returns the crypto summary as the terminal shows it: the facts
// after "Crypto", then the commands, or nil when there is nothing to
// count.
func (s CryptoSummary) Lines() []string {
	const head, indent = "Crypto  ", "        "
	facts := s.Facts()
	if len(facts) == 0 {
		return nil
	}
	out := []string{head + facts[0]}
	for _, f := range append(facts[1:], s.Commands()...) {
		out = append(out, indent+f)
	}
	return out
}

func uses(n int) string {
	if n == 1 {
		return "1 use"
	}
	return fmt.Sprintf("%d uses", n)
}

// CryptoRow is one crypto asset in the crypto table of a preset.
type CryptoRow struct {
	Status    finding.CryptoStatus
	Label     string
	Operation string
	// Where is file:line of the first call, with the count of the others.
	Where   string
	Library string
}

// CryptoTable is the crypto inventory that a person reads after a scan
// with a preset.
type CryptoTable struct {
	Profile string
	// Uses counts the calls of all crypto assets, and Files the files that
	// hold them. Action counts the calls that are broken, not approved or
	// quantum-vulnerable, and Acceptable the calls that are acceptable.
	Uses, Files, Action, Acceptable int
	// Rows are the assets that are not acceptable: broken, not approved,
	// quantum-vulnerable, then unknown, and then by label.
	Rows []CryptoRow
}

// CryptoInventory builds the crypto table of the capabilities. A removed
// capability is not in it.
func CryptoInventory(caps []*report.Capability, profile string) CryptoTable {
	t := CryptoTable{Profile: profile}
	files := map[string]bool{}
	for _, c := range caps {
		if c.Change == model.ChangeRemoved {
			continue
		}
		for i := range c.CryptoAssets {
			a := &c.CryptoAssets[i]
			n := len(a.Occurrences)
			t.Uses += n
			for _, o := range a.Occurrences {
				files[o.File] = true
			}
			switch a.Status {
			case finding.CryptoAcceptable:
				t.Acceptable += n
				continue
			case finding.CryptoBroken, finding.CryptoNotApproved, finding.CryptoQuantumVulnerable:
				t.Action += n
			}
			if n == 0 {
				continue
			}
			where := fmt.Sprintf("%s:%d", a.Occurrences[0].File, a.Occurrences[0].Line)
			if n > 1 {
				where += fmt.Sprintf(" (+%d)", n-1)
			}
			t.Rows = append(t.Rows, CryptoRow{Status: a.Status, Label: a.Label(), Operation: a.Operation, Where: where, Library: a.Library})
		}
	}
	t.Files = len(files)
	rank := func(s finding.CryptoStatus) int { return slices.Index(finding.CryptoStatuses(), s) }
	slices.SortStableFunc(t.Rows, func(a, b CryptoRow) int {
		return cmp.Or(cmp.Compare(rank(a.Status), rank(b.Status)), cmp.Compare(a.Label, b.Label), cmp.Compare(a.Where, b.Where))
	})
	return t
}

// Heading is the heading of the crypto table, as "Crypto: 23 uses in 5
// files, 4 need action (profile nist-ir-8547)".
func (t CryptoTable) Heading() string {
	return fmt.Sprintf("Crypto: %s in %d %s, %d need action (profile %s)", uses(t.Uses), t.Files, plural(t.Files, "file", "files"), t.Action, t.Profile)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
