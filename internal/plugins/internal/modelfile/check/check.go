// Package check is the authoring surface of a model check. A check reads the
// views of the parts of a model artifact and returns signals. A signal is
// evidence: a place, a visible snippet, what it shows and how strong its
// proof is. A check sets no severity and no attack flag, and it decides no
// gate. The model control maps signals to findings, and the policy decides
// the gate.
package check

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
)

// Grade is what a signal shows about a part. The model control maps it to
// the severity of the finding.
type Grade string

const (
	// RunsCode is a part that runs code when a loader reads it, such as a
	// pickle that calls os.system, or an executable after the declared
	// data.
	RunsCode Grade = "runs-code"
	// Evasive is a part that hides what it does or that is built to evade
	// a scanner, such as a call outside the allowlist, a magic that does not
	// match the file name, or a template that adds role text on a trigger.
	Evasive Grade = "evasive"
	// Unknown is a part that vet cannot show to be safe, such as an unknown
	// pickle call, a new template with no commands, or trailing bytes that
	// are not executable.
	Unknown Grade = "unknown"
)

// grades are the grades from the weakest to the strongest.
var grades = []Grade{Unknown, Evasive, RunsCode}

// Valid reports whether the grade is in the closed set.
func (g Grade) Valid() bool { return slices.Contains(grades, g) }

// Within reports whether g is a valid grade at most as strong as max.
func (g Grade) Within(max Grade) bool {
	return g.Valid() && slices.Index(grades, g) <= slices.Index(grades, max)
}

// Proof is how a check knows what a signal shows. The model control maps it
// to the confidence of the finding.
type Proof string

const (
	// Structural is a proof from the structure of the bytes, such as an
	// opcode path to a dangerous call or an executable magic in the
	// trailing bytes.
	Structural Proof = "structural"
	// Heuristic is a rule that matches a shape, such as a command in the
	// text of a template.
	Heuristic Proof = "heuristic"
	// Metadata is a sign from metadata only, such as a name.
	Metadata Proof = "metadata"
)

// Scope says how often a check runs on an artifact.
type Scope int

const (
	// PerPart runs the check once for each part that it accepts.
	PerPart Scope = iota
	// PerArtifact runs the check once with every part, for a sign that
	// spans parts.
	PerArtifact
)

// Info describes the control id that a check feeds. The model control lists
// it in its ControlInfo.
type Info struct {
	ID          string
	Title       string
	Description string
	Remediation string
	// Technique is the attack technique that the check finds. The control
	// names it only when the control id is an attack control.
	Technique string
	// MaxGrade is the strongest grade that the check gives. It sets the
	// default severity of the control id. The runner rejects a signal with
	// no grade or with a stronger one.
	MaxGrade Grade
}

// Check is one model check. It is a value in a list, not a plugin.
type Check struct {
	Info Info
	// Kinds, Formats and Dialects select the parts of a PerPart check. An
	// empty list takes every value.
	Kinds    []artifact.Kind
	Formats  []artifact.Format
	Dialects []artifact.Dialect
	Scope    Scope
	// Version changes when the check changes what it reports.
	// Fingerprint folds it into the version of a stored result.
	Version int
	Run     func(*Input) ([]Signal, error)
}

// Accepts reports whether a PerPart check runs on the part.
func (c *Check) Accepts(p *artifact.Part) bool {
	return in(c.Kinds, p.Kind) && in(c.Formats, p.Format) && in(c.Dialects, p.Dialect)
}

func in[T comparable](list []T, v T) bool { return len(list) == 0 || slices.Contains(list, v) }

// Input is what a check reads.
type Input struct {
	// Views builds each view of a part once, as gguf.Of(in.Views, in.Part).
	Views *view.Session
	// Part is the part of a PerPart check. It is nil for PerArtifact.
	Part *artifact.Part
	// Parts are every part of the artifact after the split.
	Parts []*artifact.Part
}

// At is the place of a signal in its part.
type At struct {
	// Offset is the byte offset in the part when HasOffset is set. A
	// signal on the whole part, such as a wrapper, has none.
	Offset    int64
	HasOffset bool
	// Line is the line in a text part, from 1, or 0.
	Line int
	// Key is a stable name of the place, such as a pickle callable or a
	// command word. Pull request mode pairs the signals of the head and
	// the base by it, with the part and the visible text.
	Key string
}

// Signal is one piece of evidence of a check. The runner sets Check,
// Technique, and the Origin of a PerPart check.
type Signal struct {
	Check     string
	Technique string
	// Origin is the origin of the part. A PerArtifact check sets it.
	Origin artifact.Origin
	At     At
	// FileOffset is At.Offset in the root file, or -1 when the signal has
	// no offset or the part holds decoded bytes. The runner sets it.
	FileOffset int64
	// Title says what the part does, as "The pickle stream calls
	// os.system on load".
	Title string
	// Visible is the text that a reader of the part sees at the place. The
	// control escapes it and defangs its URLs. It never holds payload bytes.
	Visible string
	// Grade is what the signal shows. Each signal sets it.
	Grade Grade
	// Proof is empty for a heuristic.
	Proof Proof
}

// Ref names the part of the signal, as "q4.gguf#tokenizer.chat_template",
// for a report and a finding key.
func (s Signal) Ref() string { return s.Origin.Ref() }

// maxExcerpt is the longest excerpt, in runes.
const maxExcerpt = 160

// Excerpt returns the line of text that holds the byte index i, for
// Signal.Visible. A line over 160 runes is cut to a window that holds i,
// with "..." at each cut end.
func Excerpt(text string, i int) string {
	i = min(max(i, 0), len(text))
	start := strings.LastIndexByte(text[:i], '\n') + 1
	end := strings.IndexByte(text[i:], '\n')
	if end < 0 {
		end = len(text)
	} else {
		end += i
	}
	line := text[start:end]
	at := i - start
	if utf8.RuneCountInString(line) <= maxExcerpt {
		return strings.TrimSpace(line)
	}
	lo, hi := max(at-maxExcerpt/4, 0), min(at+3*maxExcerpt/4, len(line))
	for lo > 0 && !utf8.RuneStart(line[lo]) {
		lo--
	}
	for hi < len(line) && !utf8.RuneStart(line[hi]) {
		hi++
	}
	out := strings.TrimSpace(line[lo:hi])
	if lo > 0 {
		out = "..." + out
	}
	if hi < len(line) {
		out += "..."
	}
	return out
}

// Fingerprint is the version of a list of checks. A stored result of an
// artifact is current only while the fingerprint stays the same.
func Fingerprint(checks []Check) string {
	var b strings.Builder
	for _, c := range checks {
		b.WriteString(c.Info.ID + "@" + strconv.Itoa(c.Version) + "\n")
	}
	h := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(h[:8])
}
