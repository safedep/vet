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

	"github.com/safedep/dry/log"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/checks"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/scan"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/split"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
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

// maxBytes and maxReads are the read budget of one model file. They cover
// the headers, the zip central directory and the pickle members of a real
// model, never the weights.
const (
	maxBytes = 256 << 20
	maxReads = 1 << 16
)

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
	Description: "vet could not run each model check on the whole file. The read budget ran out, a part did not parse, or the file system gave no random access to a large file. vet does not report such a file as clean, because an attacker can pad or break a file to hide a payload from a scanner. A diagnostic of the scan says what vet could not read.",
	Remediation: "Check the file with another scanner, or get the model in the safetensors format from its publisher.",
	Grade:       check.Unknown,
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
		case !i.Grade.Valid():
			return nil, fmt.Errorf("model check %s has the grade %q, which the model control does not map", i.ID, i.Grade)
		case ch.Run == nil:
			return nil, fmt.Errorf("model check %s has no Run", i.ID)
		}
		if _, dup := c.byID[i.ID]; dup {
			return nil, fmt.Errorf("two model checks have the id %s", i.ID)
		}
		c.byID[i.ID] = i
		info := plugin.ControlInfo{
			ID: i.ID, Family: finding.FamilyModel, Severity: severity(i.ID, i.Grade),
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
// reports only the signals that the base did not have.
func (c *Control) Evaluate(ctx context.Context, m *model.Manifest, _ plugin.State) ([]finding.Finding, error) {
	if m.Kind != model.ManifestKindModel || m.Root == nil {
		return nil, nil
	}
	head, err := c.run(ctx, m.Root, m.Path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", m.Path, err)
	}
	if head.Partial {
		c.partly(m, head.Diagnostics)
	}
	base := c.baseKeys(ctx, m)
	seen := map[string]int{}
	var out []finding.Finding
	for _, s := range signalsOf(head, m.Path) {
		k := signalKey(s)
		if base != nil && base[k] > 0 {
			base[k]--
			continue
		}
		f := c.finding(m.Path, s, seen)
		if base != nil {
			f.Change = model.ChangeAdded
		}
		out = append(out, f)
	}
	return out, nil
}

func (c *Control) run(ctx context.Context, fsys fs.FS, path string) (*scan.Result, error) {
	a, err := artifact.Local(fsys, path)
	if err != nil {
		return nil, err
	}
	res := scan.Run(ctx, view.NewSession(artifact.NewBudget(artifact.Limits{Bytes: maxBytes, Reads: maxReads})), a, split.All(), c.checks)
	return res, a.Close()
}

// baseKeys returns the count of each signal key of the base version of the
// file in pull request mode, or nil in a full scan. A file that the base
// does not have, or that vet cannot read there, gives an empty map. Then
// each signal counts as new, so vet reports more, not less.
func (c *Control) baseKeys(ctx context.Context, m *model.Manifest) map[string]int {
	if m.Base == nil && !m.Change.Introduces() {
		return nil
	}
	keys := map[string]int{}
	if m.Base == nil {
		return keys
	}
	res, err := c.run(ctx, m.Base, m.Path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			log.Warnf("model: read the base of %s: %v. vet takes each signal as new", m.Path, err)
		}
		return keys
	}
	for _, s := range signalsOf(res, m.Path) {
		keys[signalKey(s)]++
	}
	return keys
}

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
	return append(slices.Clone(r.Signals), check.Signal{
		Check: IDPartlyChecked, Part: path, At: check.At{Key: "partly-checked"},
		Title: "vet checked only part of the model file" + reason, Grade: check.Unknown, Proof: check.Structural,
	})
}

// signalKey is the identity of a signal across the head and the base
// version of a file. It leaves out the offset and the line, which an edit
// elsewhere in the part moves.
func signalKey(s check.Signal) string {
	return s.Check + "\x00" + s.Part + "\x00" + s.At.Key + "\x00" + finding.NormalizeSnippet(s.Visible)
}

// finding returns the finding of a signal on the model file. The part and
// the key of the signal go in the discriminator and in the evidence, so
// each part of a file gets its own finding id. seen counts the signals of
// one key, so that each one has its own id.
func (c *Control) finding(path string, s check.Signal, seen map[string]int) finding.Finding {
	info := c.byID[s.Check]
	disc := s.Part + "\x00" + s.At.Key
	k := s.Check + "\x00" + disc + "\x00" + finding.NormalizeSnippet(s.Visible)
	occ := seen[k]
	seen[k]++
	locus := finding.Locus{Path: path, Snippet: visible(s.Visible)}
	if s.Part == path && s.At.Line > 0 {
		locus.StartLine, locus.EndLine = s.At.Line, s.At.Line
	}
	f := finding.ForFile(finding.Meta{
		ControlID: s.Check, Family: finding.FamilyModel, Severity: severity(s.Check, s.Grade), Confidence: confidence(s.Proof),
		Title: visible(cmp.Or(s.Title, info.Title)), Description: info.Description,
	}, locus, finding.Key{Discriminator: disc, Occurrence: occ})
	f.Evidence = []finding.Evidence{{Source: "model", Summary: where(s)}}
	f.Remediation = &finding.Remediation{Summary: info.Remediation}
	return f
}

// where names the part and the place of a signal.
func where(s check.Signal) string {
	parts := []string{"part " + visible(s.Part)}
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

// lowUnknown are the checks whose unknown grade gives a low finding. Of
// 168 real pickle files, 12 got the unknown grade from libraries such as
// pyannote, flair and rdkit. At medium severity these findings hide the
// pickles that run code.
var lowUnknown = map[string]bool{"unsafe-pickle": true}

// severity maps the grade of a signal of a check to the severity of a
// finding (FOU-705).
func severity(id string, g check.Grade) finding.Severity {
	switch {
	case g == check.RunsCode:
		return finding.SeverityCritical
	case g == check.Evasive:
		return finding.SeverityHigh
	case lowUnknown[id]:
		return finding.SeverityLow
	}
	return finding.SeverityMedium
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
var url = regexp.MustCompile(`(?i)\b(h)tt(ps?)://([^\s/'"<>\\]+)`)

// defang breaks the URLs of a text, as hxxps[:]//x[.]example/p, so that a
// report gives no link to a payload. A report format then also adds no
// character outside ASCII to stop a link.
var defang = strings.NewReplacer("://", "[:]//", "www.", "www[.]", "WWW.", "WWW[.]")

// visible returns text of a model file as a reader can see it in a report:
// ASCII only, each other character as an escape, and each URL defanged.
func visible(text string) string {
	text = url.ReplaceAllStringFunc(text, func(u string) string {
		m := url.FindStringSubmatch(u)
		return m[1] + "xx" + m[2] + "[:]//" + strings.ReplaceAll(m[3], ".", "[.]")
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
