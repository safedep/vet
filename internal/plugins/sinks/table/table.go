// Package table is the table format, the default in rich mode: the count
// cards, the most severe findings and the AI and crypto capabilities. The step lines and the gate line go
// to stderr, so the table is the data part of the scan view.
package table

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/internal/overview"
	"github.com/safedep/vet/v2/internal/plugins/internal/optschema"
	"github.com/safedep/vet/v2/internal/plugins/internal/render"
	"github.com/safedep/vet/v2/internal/tui/output"
	"github.com/safedep/vet/v2/internal/tui/page"
	"github.com/safedep/vet/v2/internal/tui/table"
	"github.com/safedep/vet/v2/internal/tui/theme"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/report"
)

// Name is the format name.
const Name = "table"

// DefaultLimit is the number of rows that the table shows.
const DefaultLimit = 10

// wideWidth is the terminal width from which the findings table shows the
// CONTROL and WHERE columns, and the capability table the CALL column.
const wideWidth = 110

// minTextWidth is the narrowest FINDING column. When the other columns
// leave less room, the table also cuts them.
const minTextWidth = 16

// textWidth is the FINDING width under which the table drops CONTROL, then
// WHERE.
const textWidth = 24

// maxCapability is the widest CAPABILITY cell. The table cuts a longer
// name.
const maxCapability = 40

// textLines is the most lines that the FINDING text of a row takes. A
// longer text ends with an ellipsis.
const textLines = 2

// Options are the options of the table format.
type Options struct {
	// All shows every finding on its own row, with no limit.
	All bool `json:"all"`
	// Limit is the number of rows to show. Zero means DefaultLimit.
	Limit int `json:"limit"`
}

// Sink writes the table format.
type Sink struct {
	all   bool
	limit int
	page  page.Page
}

// New builds the sink from its options.
func New(cfg plugin.Config) (plugin.Sink, error) {
	var o Options
	if err := cfg.Decode(&o); err != nil {
		return nil, err
	}
	s := Sink{limit: DefaultLimit, page: page.For(output.Plain)}
	switch {
	case o.All:
		s.all, s.limit = true, 0
	case o.Limit < 0:
		return nil, fmt.Errorf("table: limit must be 0 or more, got %d", o.Limit)
	case o.Limit > 0:
		s.limit = o.Limit
	}
	return s, nil
}

// WithMode returns the sink for the output mode of its destination. The
// sink draws plain text until the runner gives it the rich mode, because
// only a terminal shows rich text.
func (s Sink) WithMode(m output.Mode) plugin.Sink {
	s.page = page.For(m)
	return s
}

// row is one row of the findings table: one finding, or the vulnerability
// findings of one package. The first finding is the most severe.
type row []*finding.Finding

// Write writes the cards and the findings table.
func (s Sink) Write(ctx context.Context, r plugin.Report, w io.Writer) error {
	h, t := r.Header(), r.Trailer()
	delta := h.Scan.Mode == report.ScanModeDelta
	if sum := t.Summary; sum.Manifests == 0 && sum.Packages == 0 && sum.Findings == 0 && sum.Capabilities == 0 && sum.Inventory == 0 {
		// A scan that read nothing has nothing to count. The scan view
		// warns that it found no manifest, so zero cards and "No
		// findings" do not read as a clean result.
		return nil
	}

	var open []*finding.Finding
	var ids []string
	var tools []*report.InventoryItem
	changed := 0
	err := render.EachRecord(ctx, r, func(rec *report.Record) error {
		switch f := rec.Finding; {
		case rec.Package != nil && rec.Package.Change.Introduces():
			changed++
		case rec.Inventory != nil:
			tools = append(tools, rec.Inventory)
		case f != nil:
			ids = append(ids, f.ID)
			if !f.Suppressed() {
				open = append(open, f)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	caps, err := capabilities(ctx, r)
	if err != nil {
		return err
	}
	// With a crypto profile, the quantum-vulnerable uses that the change
	// did not add collapse into one summary line, unless the sink lists
	// all findings.
	listed := open
	if h.Scan.Crypto != nil && !s.all {
		listed = slices.DeleteFunc(slices.Clone(open), overview.Collapsed)
	}
	rows := s.rows(listed)
	shown := rows
	if s.limit > 0 && len(shown) > s.limit {
		shown = shown[:s.limit]
	}
	// The summary counts the broken and the not approved uses too, so the
	// row limit never hides them with no word.
	var cryptoLines []string
	if h.Scan.Crypto != nil && !s.all && h.Scan.Preset == "" {
		sum := overview.SummarizeCrypto(open, caps)
		for _, r := range rows[len(shown):] {
			sum.BrokenHidden += len(slices.DeleteFunc(slices.Clone(r), func(f *finding.Finding) bool { return !overview.Uncollapsed(f) }))
		}
		cryptoLines = sum.Lines()
	}

	packages := t.Summary.Packages
	if delta {
		packages = changed
	}
	parts := []string{s.page.Cards(cards(h, t, packages)...)}
	change, same := sameChange(shown)
	switch {
	case len(shown) == 0 && len(listed) < len(open):
		// Each open finding is in the crypto summary line.
	case len(shown) == 0:
		checked := plural(packages, "package", "packages")
		if delta {
			checked = plural(packages, "changed package", "changed packages")
		}
		text := "No findings. " + checked + " checked."
		if off := h.Scan.Skipped; len(off) > 0 {
			text += fmt.Sprintf(" The %s checks did not run.", overview.SkippedChecks(off))
		}
		parts = append(parts, s.page.Success(text))
	default:
		parts = append(parts, s.findingTable(shown, report.ShortIDLength(ids), delta && !same, output.Width()))
	}
	hints := s.findingHints(len(listed), rows, len(shown), t.Summary.Suppressed)
	if text := changeHint(change); delta && same && text != "" {
		hints = append([]string{s.page.Hint(text)}, hints...)
	}
	if len(hints) > 0 {
		parts = append(parts, strings.Join(hints, "\n"))
	}
	if len(cryptoLines) > 0 {
		for i, l := range cryptoLines {
			cryptoLines[i] = render.Text(l)
		}
		parts = append(parts, strings.Join(cryptoLines, "\n"))
	}
	if h.Scan.Crypto != nil && h.Scan.Preset != "" {
		parts = append(parts, s.cryptoTable(overview.CryptoInventory(caps, h.Scan.Crypto.Profile))...)
	}
	if len(tools) > 0 {
		parts = append(parts, s.toolTable(tools)...)
	}
	if len(caps) > 0 {
		parts = append(parts, s.capabilityTable(caps, delta)...)
	}
	_, err = io.WriteString(w, page.Join(parts...)+"\n")
	return err
}

// rows puts each finding on a row. With no --all, the vulnerability findings
// of one package in one manifest share a row.
func (s Sink) rows(fs []*finding.Finding) []row {
	var rows []row
	at := map[string]int{}
	for _, f := range fs {
		if k, ok := render.PackageGroup(f); !s.all && ok && f.Family == finding.FamilyVulnerability {
			if i, ok := at[k]; ok {
				rows[i] = append(rows[i], f)
				continue
			}
			at[k] = len(rows)
		}
		rows = append(rows, row{f})
	}
	// A finding that fails the gate comes first, so the row limit never
	// hides it. Then the rows keep the report order.
	slices.SortStableFunc(rows, func(a, b row) int {
		if fa, fb := a.failing(), b.failing(); fa != fb {
			if fa {
				return -1
			}
			return 1
		}
		return finding.Compare(a[0], b[0])
	})
	return rows
}

// findingTable drops CONTROL and WHERE on a narrow terminal, then shows the
// reach level with no evidence. FINDING takes
// the width that the other columns leave, and wraps onto a second line, so
// that a cut falls on the FINDING text and not on the subject or the place.
// When FINDING gets less than textWidth, the table drops CONTROL, then
// WHERE.
func (s Sink) findingTable(rows []row, idLen int, delta bool, width int) string {
	wide := width >= wideWidth
	l := s.findingLayout(rows, idLen, delta, wide, wide, true)
	if l.room(width) < textWidth && wide {
		l = s.findingLayout(rows, idLen, delta, false, true, true)
	}
	if l.room(width) < textWidth && wide {
		l = s.findingLayout(rows, idLen, delta, false, false, true)
	}
	if l.room(width) < textWidth {
		l = s.findingLayout(rows, idLen, delta, false, false, false)
	}
	room := max(l.room(width), minTextWidth)
	cols := make([]table.Column, len(l.cells[0]))
	cols[l.textAt] = table.Column{Fit: table.Wrap, Max: room, Lines: textLines}
	tbl := s.page.Table().Headers(l.cells[0]...).Columns(cols...)
	for i, row := range l.cells[1:] {
		row[l.textAt] = rows[i].text(room)
		tbl.Row(row...)
	}
	return tbl.Render()
}

// layout is the cells of the findings table with an empty FINDING column.
type layout struct {
	cells  [][]string
	textAt int
}

// findingLayout lays out the columns. With no fullReach, REACH shows the
// level alone, as "called", so that a narrow terminal keeps the subject.
func (s Sink) findingLayout(rows []row, idLen int, delta, control, where, fullReach bool) layout {
	headers := []string{"SEVERITY", "ID"}
	gated := slices.ContainsFunc(rows, func(r row) bool { return r.gate() != nil })
	if gated {
		headers = append(headers, "GATE")
	}
	if control {
		headers = append(headers, "CONTROL")
	}
	if delta {
		headers = append(headers, "CHANGE")
	}
	headers = append(headers, "SUBJECT")
	reach := slices.ContainsFunc(rows, func(r row) bool { return r.reach() != nil })
	if reach {
		headers = append(headers, "REACH")
	}
	headers = append(headers, "FINDING")
	textAt := len(headers) - 1
	if where {
		headers = append(headers, "WHERE")
	}
	cells := [][]string{headers}
	for _, r := range rows {
		f := r[0]
		row := []string{s.badge(f.Severity), f.ID[:min(idLen, len(f.ID))]}
		if gated {
			row = append(row, gateText(r.gate()))
		}
		if control {
			row = append(row, render.Text(f.ControlID))
		}
		if delta {
			row = append(row, strings.ToLower(string(f.Change)))
		}
		row = append(row, render.Subject(f))
		if reach {
			row = append(row, reachText(r.reach(), fullReach))
		}
		row = append(row, "")
		if where {
			row = append(row, render.Where(f))
		}
		cells = append(cells, row)
	}
	return layout{cells: cells, textAt: textAt}
}

// room is the width that the other columns leave to FINDING. Each column
// takes two cells of padding and one of border, and the table one more
// border.
func (l layout) room(width int) int {
	room := width - 1 - 3
	for i := range l.cells[0] {
		if i != l.textAt {
			room -= columnWidth(l.cells, i) + 3
		}
	}
	return room
}

func columnWidth(rows [][]string, col int) int {
	w := 0
	for _, r := range rows {
		w = max(w, ansi.StringWidth(r[col]))
	}
	return w
}

// gate is the gate record of the row: the first finding that fails the
// gate, else the first finding with a record.
func (r row) gate() *finding.GateRecord {
	var first *finding.GateRecord
	for _, f := range r {
		if f.Fails() {
			return f.Gate
		}
		if first == nil {
			first = f.Gate
		}
	}
	return first
}

// reach is the reach of the row: the riskiest reach of its findings, so a
// called vulnerability is never hidden behind one that is not called.
// reachText is the REACH cell: the label, or the level alone in a narrow
// table. A row with no reach has an empty cell.
func reachText(r *finding.Reach, full bool) string {
	switch {
	case r == nil:
		return ""
	case full:
		return r.Label()
	}
	return r.Level.Text()
}

func (r row) reach() *finding.Reach { return render.TopReach(r) }

func (r row) failing() bool { return slices.ContainsFunc(r, (*finding.Finding).Fails) }

// gateText is the short form of a gate record, as "fail no-malware" or
// "fail --fail-on high".
func gateText(g *finding.GateRecord) string {
	if g == nil {
		return ""
	}
	return render.Text(string(g.Action) + " " + g.Short())
}

// text describes the row: the title of one finding, or the count of the
// vulnerabilities by severity, as "6 vulnerabilities: 2 critical, 4 high".
// When that is wider than room, the count leaves out the total. A
// vulnerability row ends with the version that fixes each of its findings.
func (r row) text(room int) string {
	var fix string
	if v := r.fix(); v != "" {
		fix = fmt.Sprintf(" (fix %s)", render.Text(v))
	}
	if len(r) == 1 {
		return render.Title(r[0]) + fix
	}
	counts := map[finding.Severity]int{}
	for _, f := range r {
		counts[f.Severity]++
	}
	var by []string
	for _, sev := range finding.Severities() {
		if n := counts[sev]; n > 0 {
			by = append(by, fmt.Sprintf("%d %s", n, sev))
		}
	}
	short := strings.Join(by, ", ") + fix
	total := plural(len(r), "vulnerability", "vulnerabilities") + ":"
	switch {
	case fits(total+" "+short, room, 1):
		return total + " " + short
	case fits(total, room, 1) && fits(short, room, textLines-1):
		// The total takes the first line of the cell, so that no count
		// splits across two lines.
		return total + "\n" + short
	}
	return short
}

// fits reports whether text wraps into n lines of the width room.
func fits(text string, room, n int) bool {
	return strings.Count(ansi.Wrap(text, room, ""), "\n") < n
}

// fix is the highest fixed version of a vulnerability row, under the order
// of the ecosystem. With no order it lists each fixed version. It is empty
// when a finding of the row has no fixed version.
func (r row) fix() string {
	var versions []model.PackageVersion
	for _, f := range r {
		if f.Family != finding.FamilyVulnerability || f.Remediation == nil || f.Remediation.FixedVersion == "" || f.Subject.Package == nil {
			return ""
		}
		id, err := f.Subject.Package.PackageVersion()
		if err != nil {
			return ""
		}
		v := id.WithVersion(f.Remediation.FixedVersion)
		if !slices.ContainsFunc(versions, v.Equal) {
			versions = append(versions, v)
		}
	}
	if len(versions) == 0 {
		return ""
	}
	highest := versions[0]
	for _, v := range versions[1:] {
		c, err := v.Compare(highest)
		if err != nil {
			raw := make([]string, len(versions))
			for i, v := range versions {
				raw[i] = v.RawVersion()
			}
			return strings.Join(raw, ", ")
		}
		if c > 0 {
			highest = v
		}
	}
	return highest.RawVersion()
}

// findingHints says what the table leaves out, and where to read it.
func (s Sink) findingHints(findings int, rows []row, shown, suppressed int) []string {
	const all = "vet report show --all lists each finding."
	var hints []string
	grouped := len(rows) < findings
	switch more := len(rows) - shown; {
	case grouped && more > 0:
		hints = append(hints, fmt.Sprintf("%s. The table shows %d of %d rows.", findingCount(rows), shown, len(rows)), all)
	case grouped:
		hints = append(hints, findingCount(rows)+". "+all)
	case more > 0:
		hints = append(hints, fmt.Sprintf("%s. %s", plural(more, "more finding", "more findings"), all))
	}
	switch {
	case suppressed == 1:
		hints = append(hints, "1 suppressed finding. vet report show -o json lists it.")
	case suppressed > 1:
		hints = append(hints, fmt.Sprintf("%d suppressed findings. vet report show -o json lists them.", suppressed))
	}
	for i, h := range hints {
		hints[i] = s.page.Hint(h)
	}
	return hints
}

// findingCount counts the attack findings, then the vulnerability findings
// and their packages, as "2 attack findings, 85 vulnerabilities in 3
// packages". It names the attacks first, so that a long list of
// vulnerabilities does not hide them.
func findingCount(rows []row) string {
	attacks, findings, packages := 0, 0, 0
	for _, r := range rows {
		for _, f := range r {
			if f.Attack != nil {
				attacks++
			}
		}
		if r[0].Family == finding.FamilyVulnerability {
			findings += len(r)
			packages++
		}
	}
	count := fmt.Sprintf("%s in %s", plural(findings, "vulnerability", "vulnerabilities"), plural(packages, "package", "packages"))
	if attacks > 0 {
		count = plural(attacks, "attack finding", "attack findings") + ", " + count
	}
	return count
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// capabilities returns the capabilities of the report in reader order.
func capabilities(ctx context.Context, r plugin.Report) ([]*report.Capability, error) {
	var out []*report.Capability
	for c, err := range r.Capabilities(ctx) {
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	slices.SortStableFunc(out, report.CompareCapabilities)
	return out, nil
}

// capabilityTable renders the AI and crypto section: one row for each
// capability, with the first call site.
func (s Sink) capabilityTable(caps []*report.Capability, delta bool) []string {
	wide := output.Width() >= wideWidth
	headers := []string{"KIND"}
	if delta {
		headers = append(headers, "CHANGE")
	}
	headers = append(headers, "CAPABILITY", "TAGS", "WHERE")
	if wide {
		headers = append(headers, "CALL")
	}
	cols := make([]table.Column, len(headers))
	cols[slices.Index(headers, "CAPABILITY")] = table.Column{Max: maxCapability}
	tbl := s.page.Table().Headers(headers...).Columns(cols...)
	shown := caps
	if s.limit > 0 && len(shown) > s.limit {
		shown = shown[:s.limit]
	}
	for _, c := range shown {
		row := []string{strings.ToUpper(string(c.Kind()))}
		if delta {
			row = append(row, strings.ToLower(string(c.Change)))
		}
		row = append(row, render.Text(c.Name()), s.tags(c), CapabilityWhere(c))
		if wide {
			row = append(row, call(c))
		}
		tbl.Row(row...)
	}
	parts := []string{s.page.Heading("AI and crypto: " + kindCounts(caps)), tbl.Render()}
	if more := len(caps) - len(shown); more > 0 {
		parts = append(parts, s.page.Hint(plural(more, "more capability", "more capabilities")+". vet report capability list lists each one."))
	}
	return parts
}

// maxCryptoRows is the most rows of the crypto table of a preset.
const maxCryptoRows = 20

// cryptoTable renders the crypto inventory of a scan with a preset: one row
// for each asset that is not acceptable, the most severe first.
func (s Sink) cryptoTable(t overview.CryptoTable) []string {
	// STATUS and WHERE stay whole on a narrow terminal: a path loses its
	// start, not its line number, and LIBRARY and OPERATION go first.
	tbl := s.page.Table().Headers("STATUS", "ALGORITHM", "OPERATION", "WHERE", "LIBRARY").
		Columns(table.Column{Fit: table.Keep}, table.Column{}, table.Column{Drop: 2}, table.Column{Fit: table.CutLeft}, table.Column{Drop: 1})
	shown := t.Rows[:min(len(t.Rows), maxCryptoRows)]
	for _, r := range shown {
		tbl.Row(string(r.Status), render.Text(r.Label), r.Operation, render.Text(r.Where), render.Text(r.Library))
	}
	parts := []string{s.page.Heading(t.Heading())}
	if len(shown) > 0 {
		parts = append(parts, tbl.Render())
	}
	var hints []string
	if more := len(t.Rows) - len(shown); more > 0 {
		hints = append(hints, s.page.Hint(plural(more, "more asset", "more assets")+". vet report capability list lists each one."))
	}
	switch {
	case t.Acceptable == 1:
		hints = append(hints, s.page.Hint("1 more use is acceptable: vet report capability list --tag acceptable"))
	case t.Acceptable > 1:
		hints = append(hints, s.page.Hint(fmt.Sprintf("%d more uses are acceptable: vet report capability list --tag acceptable", t.Acceptable)))
	}
	if len(hints) > 0 {
		parts = append(parts, strings.Join(hints, "\n"))
	}
	return parts
}

// CapabilityWhere is file:line of the first call site, with the count of
// the other call sites.
func CapabilityWhere(c *report.Capability) string {
	if len(c.Occurrences) == 0 {
		return ""
	}
	o := c.Occurrences[0]
	where := render.Text(o.File)
	if o.Line > 0 {
		where = fmt.Sprintf("%s:%d", where, o.Line)
	}
	if n := len(c.Occurrences) - 1; n > 0 {
		where = fmt.Sprintf("%s (+%d)", where, n)
	}
	return where
}

// call is the function that the first call site calls.
func call(c *report.Capability) string {
	if len(c.Occurrences) == 0 {
		return ""
	}
	return render.Text(c.Occurrences[0].Callee)
}

// kindCounts counts the capabilities of each kind, as "2 AI, 1 crypto".
func kindCounts(caps []*report.Capability) string {
	counts := map[report.CapabilityKind]int{}
	for _, c := range caps {
		counts[c.Kind()]++
	}
	var out []string
	for _, k := range []struct {
		kind  report.CapabilityKind
		label string
	}{{report.CapabilityAI, "AI"}, {report.CapabilityCrypto, "crypto"}, {report.CapabilityOther, "other"}} {
		if n := counts[k.kind]; n > 0 {
			out = append(out, fmt.Sprintf("%d %s", n, k.label))
		}
	}
	return strings.Join(out, ", ")
}

// tags lists the tags other than the kind tag, and then the weak tag as a
// badge in the colour of a high severity.
func (s Sink) tags(c *report.Capability) string {
	var out []string
	weak := false
	for _, t := range c.DetailTags() {
		if t == report.TagWeak {
			weak = true
			continue
		}
		out = append(out, render.Text(t))
	}
	text := strings.Join(out, ", ")
	if !weak {
		return text
	}
	b := s.page.Badge(theme.RoleHigh, strings.ToUpper(report.TagWeak))
	switch {
	case text == "":
		return b
	case strings.HasPrefix(ansi.Strip(b), " "):
		// A colour badge starts with a padding cell, which is the space
		// after the comma.
		return text + "," + b
	}
	return text + ", " + b
}

// sameChange returns the change of the rows when each row has the same
// change. A pull request table then needs no CHANGE column.
func sameChange(rows []row) (model.Change, bool) {
	if len(rows) == 0 {
		return "", false
	}
	c := rows[0][0].Change
	for _, r := range rows[1:] {
		if r[0].Change != c {
			return "", false
		}
	}
	return c, true
}

// changeVerbs name what a pull request does to a package or a file.
var changeVerbs = map[model.Change]string{
	model.ChangeAdded:      "adds",
	model.ChangeUpgraded:   "upgrades",
	model.ChangeDowngraded: "downgrades",
	model.ChangeModified:   "changes",
}

// changeHint says the change of each row of a pull request table with no
// CHANGE column.
func changeHint(c model.Change) string {
	if v, ok := changeVerbs[c]; ok {
		return "Each finding is on content that the change " + v + "."
	}
	return ""
}

// cards counts the packages and the findings. A pull request scan counts
// the packages that it changes. An endpoint audit also counts the tools.
func cards(h *report.Header, t *report.Trailer, packages int) []page.Card {
	sum := t.Summary
	crit, high := theme.RoleCritical, theme.RoleHigh
	var cs []page.Card
	if h.Scan.Kind == report.ScanKindEndpoint {
		cs = append(cs, page.Card{Label: "Tools", Value: strconv.Itoa(sum.Inventory)})
	}
	label := "Packages"
	if h.Scan.Mode == report.ScanModeDelta {
		label = "Changed"
	}
	cs = append(cs, []page.Card{
		{Label: label, Value: strconv.Itoa(packages)},
		{Label: "Findings", Value: strconv.Itoa(sum.Findings)},
		{Label: "Critical", Value: strconv.Itoa(sum.BySeverity[finding.SeverityCritical]), Accent: &crit},
		{Label: "High", Value: strconv.Itoa(sum.BySeverity[finding.SeverityHigh]), Accent: &high},
	}...)
	switch t.Gate.Outcome {
	case report.GatePass:
		pass := theme.RoleSuccess
		cs = append(cs, page.Card{Label: "Gate", Value: "PASS", Accent: &pass})
	case report.GateFail:
		fail := theme.RoleError
		cs = append(cs, page.Card{Label: "Gate", Value: "FAIL", Accent: &fail})
	}
	return cs
}

// severityRoles maps each severity to the colour role of its badge.
var severityRoles = map[finding.Severity]theme.Role{
	finding.SeverityCritical: theme.RoleCritical,
	finding.SeverityHigh:     theme.RoleHigh,
	finding.SeverityMedium:   theme.RoleMedium,
	finding.SeverityLow:      theme.RoleLow,
	finding.SeverityInfo:     theme.RoleInfo,
}

func (s Sink) badge(sev finding.Severity) string {
	role, ok := severityRoles[sev]
	if !ok {
		role = theme.RoleInfo
	}
	return s.page.Badge(role, strings.ToUpper(string(sev)))
}

// OptionsSchema returns the JSON Schema of the options.
func (s Sink) OptionsSchema() []byte { return optschema.Of(&Options{}) }

var _ plugin.Schemer = Sink{}
