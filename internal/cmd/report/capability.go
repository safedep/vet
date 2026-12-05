package report

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/internal/app"
	"github.com/safedep/vet/v2/internal/runner"
	"github.com/safedep/vet/v2/internal/state"
	"github.com/safedep/vet/v2/internal/tui"
	"github.com/safedep/vet/v2/internal/tui/escape"
	"github.com/safedep/vet/v2/internal/tui/printer"
	"github.com/safedep/vet/v2/internal/tui/table"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/report"
)

func newCapability(a *app.App) *cobra.Command {
	c := &cobra.Command{
		Use:   "capability",
		Short: "Read the AI and crypto capabilities of a saved scan",
		Long: `Read the capabilities of a saved scan: the AI SDKs, models and agent
frameworks, and the cryptographic algorithms, protocols and certificates
that the code calls. A scan of a directory on a vet build with CGO finds
them, unless plugins.codeusage.enabled is false.`,
	}
	c.AddCommand(newCapabilityList(a))
	return c
}

func newCapabilityList(a *app.App) *cobra.Command {
	var scan string
	var tags []string
	var f state.Flags
	c := &cobra.Command{
		Use:   "list",
		Short: "List the AI and crypto capabilities of a saved scan",
		Long: `List the capabilities of the last scan of the current directory, with
each code site: AI first, then weak crypto, then the other crypto. --tag
keeps the capabilities that have each tag, as ai, cryptography or weak.
A crypto status, as quantum-vulnerable, keeps the crypto assets with that
status. --scan names another scan. -o json prints the whole capabilities.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			doc, err := runner.Load(cmd.Context(), a, scan, f)
			if err != nil {
				return err
			}
			var caps []*report.Capability
			for c, err := range doc.Capabilities(cmd.Context()) {
				if err != nil {
					return err
				}
				caps = append(caps, c)
			}
			p, err := a.Printer()
			if err != nil {
				return err
			}
			return printCapabilities(p, doc.Header(), caps, tags, tui.Hint)
		},
	}
	c.Flags().StringVar(&scan, "scan", "", "Scan id prefix, last, or report file. The default is the last scan")
	c.Flags().StringArrayVar(&tags, "tag", nil, "Keep the capabilities with this tag, as ai, cryptography, weak or a crypto status. Repeatable")
	c.Flags().StringVar(&f.StateDir, "state-dir", "", "Directory of the scan index and the scan files")
	return c
}

// noProfileHint tells a person with crypto capabilities and no crypto
// profile how to judge them.
const noProfileHint = "Set plugins.crypto.options.profile to judge these uses"

// printCapabilities prints the capabilities with the tags, in their order. The table has
// the hint of a scan with crypto capabilities and no crypto profile. hint
// writes it for plain output, which has no footer. JSON has no hint.
func printCapabilities(p *printer.Printer, h *report.Header, caps []*report.Capability, tags []string, hint func(string, ...any) error) error {
	caps = keepTags(caps, tags)
	slices.SortStableFunc(caps, report.CompareCapabilities)
	rows := capabilityRows(caps, h)
	if h.Scan.Crypto == nil && slices.ContainsFunc(tags, func(t string) bool { return finding.CryptoStatus(t).Valid() }) {
		// A status needs a profile, so an empty list says how to get one.
		rows.Empty = noProfileHint
	}
	if err := p.Print(caps, rows); err != nil {
		return err
	}
	if p.Format() != printer.Plain || hint == nil {
		return nil
	}
	switch {
	case rows.Footer != "":
		return hint("%s", rows.Footer)
	case len(rows.Rows) == 0 && rows.Empty == noProfileHint:
		return hint("%s", rows.Empty)
	}
	return nil
}

// keepTags returns the capabilities with each tag. A tag that names a crypto
// status keeps the crypto assets with one of those statuses, and a
// capability with none of them goes. It does not change its input.
func keepTags(caps []*report.Capability, tags []string) []*report.Capability {
	var plain []string
	var statuses []finding.CryptoStatus
	for _, t := range tags {
		if s := finding.CryptoStatus(t); s.Valid() {
			statuses = append(statuses, s)
			continue
		}
		plain = append(plain, t)
	}
	var out []*report.Capability
	for _, c := range caps {
		if !hasTags(c, plain) {
			continue
		}
		if len(statuses) > 0 {
			kept := *c
			kept.CryptoAssets = slices.DeleteFunc(slices.Clone(c.CryptoAssets), func(a report.CryptoAsset) bool { return !slices.Contains(statuses, a.Status) })
			if len(kept.CryptoAssets) == 0 {
				continue
			}
			c = &kept
		}
		out = append(out, c)
	}
	return out
}

func hasTags(c *report.Capability, tags []string) bool {
	for _, t := range tags {
		if !c.HasTag(t) {
			return false
		}
	}
	return true
}

// capabilityRows has one row for each code site, so that a person can
// open each place in the code. With a crypto profile, a crypto capability
// has one row for each call of each crypto asset, with its label and its
// status.
func capabilityRows(caps []*report.Capability, h *report.Header) printer.Rows {
	delta := h.Scan.Mode == report.ScanModeDelta
	profile := h.Scan.Crypto != nil
	headers := []string{"KIND", "CAPABILITY", "TAGS"}
	if profile {
		headers = append(headers, "ASSET", "STATUS")
	}
	if delta {
		headers = append(headers, "CHANGE")
	}
	rows := printer.Rows{
		Headers: append(headers, "WHERE", "CALL"),
		Empty:   "The scan has no capability. A scan of a directory on a vet build with CGO finds them.",
	}
	crypto := false
	cut := 0
	for _, c := range caps {
		crypto = crypto || c.Kind() == report.CapabilityCrypto
		head := []string{strings.ToUpper(string(c.Kind())), escape.Line(c.Name()), escape.Line(strings.Join(c.DetailTags(), ", "))}
		site := func(asset, status string, change model.Change, o report.Occurrence) []string {
			row := slices.Clone(head)
			if profile {
				row = append(row, escape.Line(asset), status)
			}
			if delta {
				row = append(row, strings.ToLower(string(change)))
			}
			where := o.File
			if o.Line > 0 {
				where = fmt.Sprintf("%s:%d", o.File, o.Line)
			}
			return append(row, escape.Line(where), escape.Line(o.Callee))
		}
		if profile && len(c.CryptoAssets) > 0 {
			for _, a := range c.CryptoAssets {
				cut += a.Calls() - len(a.Occurrences)
				for _, o := range a.Occurrences {
					rows.Rows = append(rows.Rows, site(assetText(&a), string(a.Status), cmp.Or(o.Change, c.Change), o.Occurrence))
				}
			}
			continue
		}
		if len(c.Occurrences) == 0 {
			row := site("", "", c.Change, report.Occurrence{})
			rows.Rows = append(rows.Rows, row)
			continue
		}
		for _, o := range c.Occurrences {
			rows.Rows = append(rows.Rows, site("", "", c.Change, o))
		}
	}
	if crypto && !profile {
		rows.Footer = noProfileHint
	}
	if cut > 0 {
		rows.Footer = fmt.Sprintf("The report file lists the first %d calls of an asset, so %d calls are not in the list", report.MaxReportOccurrences, cut)
	}
	if profile {
		// STATUS and WHERE stay whole on a narrow terminal. CALL, TAGS and
		// KIND go first, and a path loses its start, not its line number.
		rows.Columns = make([]table.Column, len(rows.Headers))
		drop := map[string]table.Column{
			"KIND": {Drop: 3}, "TAGS": {Drop: 2}, "CALL": {Drop: 1},
			"STATUS": {Fit: table.Keep}, "CHANGE": {Fit: table.Keep}, "WHERE": {Fit: table.CutLeft},
		}
		for i, h := range rows.Headers {
			rows.Columns[i] = drop[h]
		}
	}
	return rows
}

// assetText is the label of an asset with its operation, as
// "RSA-2048 (keygen)".
func assetText(a *report.CryptoAsset) string {
	if a.Operation == "" || a.Algorithm == "" {
		return a.Label()
	}
	return a.Label() + " (" + a.Operation + ")"
}
