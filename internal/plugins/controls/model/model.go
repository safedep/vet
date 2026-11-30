// Package model is the control of the model files of a target. Each model
// check is one control id. The control runs the checks on the file of a
// model manifest, maps each signal to a finding, and sets its severity and
// its confidence. The engine sets the attack flag from the control info, so
// a check cannot mark its own finding.
package model

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/checks"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/scan"
	"github.com/safedep/vet/v2/internal/plugins/internal/optschema"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/report"
)

// Name is the plugin name and the config key under plugins.
const Name = "model"

// CodePartlyChecked is the diagnostic code of a model file that vet checked
// only in part. The budget, an unread file or a part that vet could not
// parse stops the checks, and the file is not clean.
const CodePartlyChecked = "model_partly_checked"

// attacks are the control ids that fail the attacks gate. A control id
// joins it in a change that shows a clean false-positive run. Until then
// each model control warns.
var attacks = map[string]bool{}

// IDPartlyChecked is the control id of a model file that vet checked only
// in part. The control gives it, not a check.
const IDPartlyChecked = "model-partly-checked"

var partlyChecked = check.Info{
	ID:          IDPartlyChecked,
	Title:       "Model file that vet checked only in part",
	Description: "vet could not run each model check on the whole file. The read budget ran out, a part did not parse, or the file system gave no random access to a large file. In pull request mode, vet also gives it when it cannot read the base version of a changed file, because it cannot tell which signals the change adds. vet does not report such a file as clean, because an attacker can pad or break a file to hide a payload from a scanner. A diagnostic of the scan says what vet could not read.",
	Remediation: "Check the file with another scanner, or get the model in the safetensors format from its publisher.",
	MaxGrade:    check.Unknown,
}

// Options are plugins.model.options.
type Options struct{}

// Control runs the model checks on the model files of a target.
type Control struct {
	checks []check.Check
	infos  []plugin.ControlInfo
	byID   map[string]check.Info
	mu     sync.Mutex
	diags  map[string]report.Diagnostic
}

// New builds the control over the built-in checks.
func New(cfg plugin.Config) (plugin.Control, error) {
	var o Options
	if err := cfg.Decode(&o); err != nil {
		return nil, err
	}
	return newControl(checks.All())
}

func newControl(list []check.Check) (*Control, error) {
	c := &Control{checks: list, byID: map[string]check.Info{}}
	for _, ch := range append(slices.Clone(list), check.Check{Info: partlyChecked, Run: noRun}) {
		i := ch.Info
		switch {
		case i.ID == "" || i.Title == "" || i.Description == "" || i.Remediation == "":
			return nil, fmt.Errorf("model check %q needs an id, a title, a description and a remediation", i.ID)
		case !i.MaxGrade.Valid():
			return nil, fmt.Errorf("model check %s has the max grade %q, which the model control does not map", i.ID, i.MaxGrade)
		case ch.Run == nil:
			return nil, fmt.Errorf("model check %s has no Run", i.ID)
		}
		if _, dup := c.byID[i.ID]; dup {
			return nil, fmt.Errorf("two model checks have the id %s", i.ID)
		}
		c.byID[i.ID] = i
		info := plugin.ControlInfo{
			ID: i.ID, Family: finding.FamilyModel, Severity: severity(i.ID, i.MaxGrade),
			Title: i.Title, Description: i.Description, Attack: attacks[i.ID],
		}
		if info.Attack {
			info.Technique = i.Technique
		}
		c.infos = append(c.infos, info)
	}
	return c, nil
}

func noRun(*check.Input) ([]check.Signal, error) { return nil, nil }

// Controls describes one control id for each model check, and
// model-partly-checked.
func (c *Control) Controls() []plugin.ControlInfo { return c.infos }

// OptionsSchema returns the JSON Schema of the options.
func (*Control) OptionsSchema() []byte { return optschema.Of(&Options{}) }

// Evaluate runs the model checks on the file of a model manifest. In pull
// request mode it also runs them on the base version of the file, and
// reports only the signals that the base did not have, or had at a lower
// severity.
func (c *Control) Evaluate(ctx context.Context, m *model.Manifest, _ plugin.State) ([]finding.Finding, error) {
	if m.Kind != model.ManifestKindModel || m.Root == nil {
		return nil, nil
	}
	if m.Base != nil && m.Change == model.ChangeUnchanged {
		// The file has the bytes of its base blob, so the change adds no
		// signal.
		return nil, nil
	}
	head, err := scan.File(ctx, m.Root, m.Path, scan.DefaultLimits, c.checks)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", m.Path, err)
	}
	base, unread := c.baseSeverities(ctx, m)
	if unread != nil {
		head.Partial = true
		head.Diagnostics = append(head.Diagnostics, "vet could not read the base version of the file, so it cannot tell which signals the change adds: "+unread.Error())
	}
	if head.Partial {
		c.partly(m, head.Diagnostics)
	}
	// The occurrence ids come from the whole head, before the base drops
	// a signal, so a finding has the same id in a full scan and in pull
	// request mode.
	sigs := signalsOf(head, m.Path)
	seen := map[string]int{}
	found := make([]finding.Finding, len(sigs))
	for i, s := range sigs {
		found[i] = c.finding(m.Path, s, seen)
	}
	switch {
	case base == nil:
		return found, nil
	case unread != nil:
		// vet cannot tell which signals the base had. A signal that it
		// drops can be the payload that the change adds, so each one stays,
		// with the change of the file, next to model-partly-checked.
		for i := range found {
			found[i].Change = model.ChangeModified
		}
		return found, nil
	}
	var out []finding.Finding
	for i, change := range compare(base, sigs, found) {
		if change != model.ChangeNone {
			found[i].Change = change
			out = append(out, found[i])
		}
	}
	return out, nil
}

// baseSeverities returns the severities of each signal key of the base
// version of the file in pull request mode, from the lowest, or nil in a
// full scan. A file that the base does not have gives an empty map, so
// each signal counts as added. A base that vet cannot read gives an error,
// because vet cannot tell which signals are new.
func (c *Control) baseSeverities(ctx context.Context, m *model.Manifest) (map[string][]finding.Severity, error) {
	if m.Base == nil && !m.Change.Introduces() {
		return nil, nil
	}
	sevs := map[string][]finding.Severity{}
	if m.Base == nil {
		return sevs, nil
	}
	res, err := scan.File(ctx, m.Base, m.Path, scan.DefaultLimits, c.checks)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return sevs, nil
	case err != nil:
		return sevs, err
	case res.Unread:
		return sevs, errors.New(strings.Join(res.Diagnostics, "; "))
	}
	for _, s := range signalsOf(res, m.Path) {
		k := signalKey(s)
		sevs[k] = append(sevs[k], severity(s.Check, s.Grade))
	}
	for _, list := range sevs {
		slices.SortFunc(list, bySeverity)
	}
	return sevs, nil
}

// compare returns the change of each head finding against the base. It is
// none when the base has the signal at the same or a higher severity,
// modified when the base has it only at a lower severity, and added when
// the base does not have it. It pairs the signals of one key from the
// lowest severity up, so a base signal never hides a rise in severity.
func compare(base map[string][]finding.Severity, sigs []check.Signal, found []finding.Finding) []model.Change {
	order := make([]int, len(found))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return bySeverity(found[a].Severity, found[b].Severity) })
	out := make([]model.Change, len(found))
	for _, i := range order {
		k := signalKey(sigs[i])
		left := base[k]
		j := slices.IndexFunc(left, func(s finding.Severity) bool { return s.AtLeast(found[i].Severity) })
		switch {
		case j >= 0:
			out[i] = model.ChangeNone
		case len(left) > 0:
			j, out[i] = len(left)-1, model.ChangeModified
		default:
			out[i] = model.ChangeAdded
			continue
		}
		base[k] = slices.Delete(left, j, j+1)
	}
	return out
}

func bySeverity(a, b finding.Severity) int { return cmp.Compare(a.Rank(), b.Rank()) }

// signalsOf returns the signals of a result, and one model-partly-checked
// signal when the checks did not cover the whole file. In pull request
// mode, a file that the base also checked only in part gives no new one.
func signalsOf(r *scan.Result, path string) []check.Signal {
	if !r.Partial {
		return r.Signals
	}
	reason := ""
	if len(r.Diagnostics) > 0 {
		reason = ": " + finding.Shorten(r.Diagnostics[0], 200)
	}
	s := check.Signal{
		Check: IDPartlyChecked, At: check.At{Key: "partly-checked"}, FileOffset: -1,
		Title: "vet checked only part of the model file" + reason, Grade: check.Unknown, Proof: check.Structural,
	}
	s.Origin.Path = path
	return append(slices.Clone(r.Signals), s)
}

// signalKey is the identity of a signal across the head and the base
// version of a file. It leaves out the offset and the line, which an edit
// elsewhere in the part moves.
func signalKey(s check.Signal) string {
	return s.Check + "\x00" + s.Ref() + "\x00" + s.At.Key + "\x00" + finding.NormalizeSnippet(s.Visible)
}

// finding returns the finding of a signal on the model file. The part and
// the key of the signal go in the discriminator and in the evidence, so
// each part of a file gets its own finding id. seen counts the signals of
// one key, so that each one has its own id.
func (c *Control) finding(path string, s check.Signal, seen map[string]int) finding.Finding {
	info := c.byID[s.Check]
	k := signalKey(s)
	occ := seen[k]
	seen[k]++
	locus := finding.Locus{Path: path, Snippet: visible(s.Visible)}
	if s.Origin.Element == "" && s.At.Line > 0 {
		locus.StartLine, locus.EndLine = s.At.Line, s.At.Line
	}
	f := finding.ForFile(finding.Meta{
		ControlID: s.Check, Family: finding.FamilyModel, Severity: severity(s.Check, s.Grade), Confidence: confidence(s.Proof),
		Title: visible(cmp.Or(s.Title, info.Title)), Description: info.Description,
	}, locus, finding.Key{Discriminator: s.Ref() + "\x00" + s.At.Key, Occurrence: occ})
	f.Evidence = []finding.Evidence{{Source: "model", Summary: where(s)}}
	f.Remediation = &finding.Remediation{Summary: info.Remediation}
	return f
}

// where names the part and the place of a signal.
func where(s check.Signal) string {
	parts := []string{"part " + visible(s.Ref())}
	if s.At.Key != "" {
		parts = append(parts, "key "+visible(s.At.Key))
	}
	if s.At.Line > 0 {
		parts = append(parts, fmt.Sprintf("line %d of the part", s.At.Line))
	}
	switch {
	case !s.At.HasOffset:
	case s.FileOffset >= 0:
		parts = append(parts, fmt.Sprintf("offset %d of the file", s.FileOffset))
	default:
		parts = append(parts, fmt.Sprintf("offset %d of the part", s.At.Offset))
	}
	return strings.Join(parts, ", ")
}

// gradeSeverity is the severity of a finding for each grade (FOU-705).
var gradeSeverity = map[check.Grade]finding.Severity{
	check.RunsCode: finding.SeverityCritical,
	check.Evasive:  finding.SeverityHigh,
	check.Unknown:  finding.SeverityMedium,
}

// checkSeverity overrides gradeSeverity for the grades of one check. Of 168
// real pickle files, 12 got the unknown grade of unsafe-pickle from
// libraries such as pyannote, flair and rdkit. At medium severity these
// findings hide the pickles that run code.
var checkSeverity = map[string]map[check.Grade]finding.Severity{
	"unsafe-pickle": {check.Unknown: finding.SeverityLow},
}

// severity maps the grade of a signal of a check to the severity of a
// finding. The control is the one place that sets it.
func severity(id string, g check.Grade) finding.Severity {
	if s, ok := checkSeverity[id][g]; ok {
		return s
	}
	return gradeSeverity[g]
}

// confidence maps a proof to the confidence of a finding (FOU-705).
func confidence(p check.Proof) finding.Confidence {
	switch p {
	case check.Structural:
		return finding.ConfidenceHigh
	case check.Metadata:
		return finding.ConfidenceLow
	}
	return finding.ConfidenceMedium
}

// url finds the scheme and the host of a web URL.
var url = regexp.MustCompile(`(?i)\b(h)tt(ps?):(/{2,})([^\s/'"<>\\]+)`)

// defang breaks the URLs of a text, as hxxps[:]//x[.]example/p, so that a
// report gives no link to a payload. A report format then also adds no
// character outside ASCII to stop a link.
var defang = strings.NewReplacer("://", "[:]//", "www.", "www[.]", "WWW.", "WWW[.]")

// visible returns text of a model file as a reader can see it in a report:
// ASCII only, each other character as an escape, and each URL defanged.
func visible(text string) string {
	text = url.ReplaceAllStringFunc(text, func(u string) string {
		m := url.FindStringSubmatch(u)
		return m[1] + "xx" + m[2] + "[:]" + m[3] + strings.ReplaceAll(m[4], ".", "[.]")
	})
	text = defang.Replace(text)
	var b strings.Builder
	for _, r := range text {
		switch {
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x80 && unicode.IsPrint(r):
			b.WriteRune(r)
		case r < 0x80:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r > 0xffff:
			fmt.Fprintf(&b, `\U%08x`, r)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.String()
}

// partly keeps one diagnostic for each model file that vet checked only in
// part.
func (c *Control) partly(m *model.Manifest, reasons []string) {
	msg := fmt.Sprintf("vet checked only part of the model file %s, so it is not clean: %s", visible(m.Path), visible(strings.Join(reasons, "; ")))
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.diags == nil {
		c.diags = map[string]report.Diagnostic{}
	}
	c.diags[m.Path] = report.Diagnostic{Level: report.DiagnosticWarning, Code: CodePartlyChecked, Component: Name, Message: msg, Change: m.Change}
}

// Diagnostics returns a warning for each model file that vet checked only
// in part.
func (c *Control) Diagnostics() []report.Diagnostic {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]report.Diagnostic, 0, len(c.diags))
	for _, k := range slices.Sorted(maps.Keys(c.diags)) {
		out = append(out, c.diags[k])
	}
	return out
}
