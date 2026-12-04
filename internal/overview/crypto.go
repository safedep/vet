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
}

// SummarizeCrypto counts the collapsed findings and the calls with an
// unknown algorithm.
func SummarizeCrypto(fs []*finding.Finding, caps []*report.Capability) CryptoSummary {
	var s CryptoSummary
	counts := map[string]int{}
	for _, f := range fs {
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
			line += fmt.Sprintf(", %d with unknown key size", s.UnknownParameter)
		}
		out = append(out, line)
	}
	if s.UnknownAlgorithm > 0 {
		out = append(out, "unknown algorithm: "+uses(s.UnknownAlgorithm))
	}
	return out
}

// Command is the command that lists the uses of the summary.
func (s CryptoSummary) Command() string {
	if s.Uses > 0 {
		return "vet report capability list --tag quantum-vulnerable"
	}
	return "vet report capability list --tag unknown"
}

// Lines returns the crypto summary as the terminal shows it: the facts
// after "Crypto", then the command, or nil when there is nothing to count.
func (s CryptoSummary) Lines() []string {
	const head, indent = "Crypto  ", "        "
	facts := s.Facts()
	if len(facts) == 0 {
		return nil
	}
	out := []string{head + facts[0]}
	for _, f := range append(facts[1:], s.Command()) {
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
