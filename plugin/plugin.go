package plugin

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"iter"
	"time"

	"github.com/google/osv-scalibr/extractor/filesystem"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/report"
)

// ErrUnavailable reports a remote backend that does not answer. A control
// that needs its data fails open: the scan continues with a diagnostic.
var ErrUnavailable = errors.New("plugin: backend unavailable")

// UnavailableError is an ErrUnavailable with a message for the user, such
// as the fix. The scan shows the message in place of the generic one.
type UnavailableError string

func (e UnavailableError) Error() string { return string(e) }

// Is makes errors.Is(err, ErrUnavailable) true.
func (e UnavailableError) Is(target error) bool { return target == ErrUnavailable }

// ArtifactKind names the kind of an artifact that a source yields.
type ArtifactKind string

const (
	ArtifactDirectory ArtifactKind = "directory"
	ArtifactImage     ArtifactKind = "image"
	ArtifactSBOM      ArtifactKind = "sbom"
	ArtifactPURL      ArtifactKind = "purl"
	ArtifactEndpoint  ArtifactKind = "endpoint"
)

// Artifact is one input to scan.
type Artifact struct {
	Kind ArtifactKind
	// Root is the file system to extract from. It is nil for a PURL.
	Root fs.FS
	// Path is the root on disk, when the artifact is on disk.
	Path string
	// Label is the target as the user typed it.
	Label string
	// Key is the canonical target key, for example the real absolute path.
	Key string
	// PURL is set for a PURL artifact.
	PURL string
	// Include limits the files that the engine reads to these paths in
	// Root, for example the one file of an SBOM artifact. Empty means every
	// file.
	Include []string
	// ControlOnly lists the paths of Include that the source names for the
	// controls only, such as a package.json in a package cache. The engine
	// runs on them only the extractors whose controls read the file itself,
	// so these files give no packages.
	ControlOnly []string
	// Manifests holds the manifests that the source reads itself, such as
	// the IDE extensions and the global packages of an endpoint. The engine
	// commits them with the manifests that it extracts.
	Manifests []*model.Manifest
	// Inventory holds the tools that the source finds that are not
	// packages, such as the MCP servers and the agent skills of an
	// endpoint (decisions P5).
	Inventory []report.InventoryItem
	// Homes holds the home directories that an endpoint audit read, with
	// their users. The inventory sync names the user of a package location
	// from them.
	Homes []Home
	// Diagnostics holds what the source could not read, such as the
	// package files of an endpoint over the cap. The report shows them with
	// the diagnostics of the scan.
	Diagnostics []*report.Diagnostic
	// Close frees what the artifact holds, such as a clone or an image. It
	// is nil when there is nothing to free. The engine calls it after the
	// extraction.
	Close func() error
}

// Home is a home directory that an endpoint audit read, and its user.
type Home struct {
	Path string                `json:"path"`
	User *report.InventoryUser `json:"user,omitempty"`
}

// Source enumerates the artifacts to scan: a directory, a repository, an
// image, an SBOM, a PURL or the endpoint.
type Source interface {
	Artifacts(ctx context.Context) iter.Seq2[Artifact, error]
}

// Extractor is Scalibr's filesystem.Extractor. vet defines no second one, so
// an extractor works in vet and in Scalibr with no rewrite.
type Extractor = filesystem.Extractor

// Enricher sets data fields on a batch of packages.
type Enricher interface {
	Enrich(ctx context.Context, pkgs []*model.Package) error
}

// PackageQuery selects packages from State.
type PackageQuery struct {
	ManifestID  string
	Ecosystem   model.Ecosystem
	ChangedOnly bool
}

// FindingQuery selects findings from State.
type FindingQuery struct {
	ControlID         string
	MinSeverity       finding.Severity
	IncludeSuppressed bool
}

// State is the streaming read view of the current scan. No method holds the
// full scan in memory.
type State interface {
	Manifests(ctx context.Context) iter.Seq2[*model.Manifest, error]
	Packages(ctx context.Context, q PackageQuery) iter.Seq2[*model.Package, error]
	Package(ctx context.Context, id model.PackageVersion) (*model.Package, error)
	Dependents(ctx context.Context, id model.PackageVersion) iter.Seq2[*model.Package, error]
	Findings(ctx context.Context, q FindingQuery) iter.Seq2[*finding.Finding, error]
	// Capabilities yields the capabilities of the target in id order.
	Capabilities(ctx context.Context) iter.Seq2[*report.Capability, error]
}

// CapabilityFinder is an enricher that also finds the capabilities of the
// target (the xBOM). The engine calls it once for each scan, after the
// enrichers, with each package of the scan. A continued scan gives Enrich
// only the packages that lack a result, so pkgs also holds the packages
// that an earlier run enriched.
type CapabilityFinder interface {
	Capabilities(ctx context.Context, pkgs []*model.Package) ([]report.Capability, error)
}

// Diagnoser is an enricher or a control that reports the limits of its
// work, such as source files that it could not parse. The engine reads the
// diagnostics once for each scan, after the enrichers or after the
// controls, and adds them to the report.
type Diagnoser interface {
	Diagnostics() []report.Diagnostic
}

// SourceEnricher is an enricher that reads the source code of the target.
// The engine calls UseSource once, before Prepare and Enrich, with the
// directory of a directory artifact, such as a local directory or a git
// clone. It passes "" for a target with no source code.
type SourceEnricher interface {
	UseSource(dir string)
}

// Grapher is a source enricher that builds the dependency graph of a
// manifest from the code on the disk, for a manifest that its extractor
// gives with no graph, such as a go.mod. The engine calls Graph during the
// extraction, after UseSource and before it stores the manifest. A nil
// graph keeps the manifest with no graph. An error stops the scan, so
// Graph returns one only when ctx is done or the cache fails, and reports
// a gap in its Diagnostics.
type Grapher interface {
	Graph(ctx context.Context, m *model.Manifest) (*model.Graph, error)
}

// ReachReporter is an enricher that searches the call graph. ReachReport
// adds the symbol data that it read, the entry points and the dependency
// code of its search to the reach of the scan header. It leaves a field
// that it did not use as it is.
type ReachReporter interface {
	ReachReport(info *report.ReachInfo)
}

// Preparer is an enricher with work that needs no package, such as the
// index of the source files. The engine calls Prepare once in its own
// goroutine when the scan starts, so the work runs while the extraction
// and the network enrichers run. Enrich must give the same result with or
// without Prepare. The engine reports no error of Prepare, so Enrich or
// Diagnostics must report it.
type Preparer interface {
	Prepare(ctx context.Context) error
}

// Work is long work of an enricher that a person waits for, such as the
// code index. A view shows its label and its run time, so a long wait does
// not look like a stopped scan.
type Work struct {
	// Name identifies the work for a machine, as code_index.
	Name string
	// Label names the work for a person, as "Indexing the source code".
	Label string
	// Started is when the work started.
	Started time.Time
	// Budget is the most time that the work takes. Zero has no limit.
	Budget time.Duration
	// Done ends the work.
	Done bool
}

// WorkReporter is an enricher that reports its long work. The engine calls
// ReportWork once, before Prepare, with the function that takes each
// report. The function does not block, and it is safe for concurrent use.
type WorkReporter interface {
	ReportWork(report func(Work))
}

// Control evaluates one manifest, loaded with its packages, and returns
// findings. A control that looks across manifests reads State.
type Control interface {
	Evaluate(ctx context.Context, m *model.Manifest, s State) ([]finding.Finding, error)
}

// ApplicationControl is a control that also checks the application as a
// whole, once for each scan, after the manifests. Its findings have an
// application subject, such as a new capability of the code, or a file
// subject for a sign that spans files, such as a payload that files split.
type ApplicationControl interface {
	EvaluateApplication(ctx context.Context, s State) ([]finding.Finding, error)
}

// ControlInfo describes one control id that a control plugin emits.
type ControlInfo struct {
	ID          string           `json:"id"`
	Family      finding.Family   `json:"family"`
	Severity    finding.Severity `json:"severity"`
	Title       string           `json:"title"`
	Description string           `json:"description"`
	// Attack marks a control that finds an attack, such as a malicious
	// package. The attacks gate fails on its findings and on no other.
	Attack bool `json:"attack,omitempty"`
	// Technique is the id of the attack technique of an attack control,
	// from the technique registry of vet. The engine copies its MITRE ATT&CK
	// ids onto each finding of the control. A finding of a technique that
	// the registry does not have gets no ATT&CK ids.
	Technique string `json:"technique,omitempty"`
}

// Describer lists the control ids that a control plugin emits. Every control
// plugin implements it, for "vet policy control list". plugintest checks it.
type Describer interface {
	Controls() []ControlInfo
}

// Report is the read view of a completed scan.
type Report interface {
	State
	Header() *report.Header
	Trailer() *report.Trailer
	// Records yields every record in the report order.
	Records(ctx context.Context) iter.Seq2[*report.Record, error]
}

// Sink writes one report format to w. It reads the report as a stream. The
// engine opens w: stdout for -o, or a temporary file that it renames into
// place for --report.
type Sink interface {
	Write(ctx context.Context, r Report, w io.Writer) error
}

// StreamSink is optional. A sink that implements it gets the header, each
// record as it commits, and the trailer, the way io.WriterTo is optional for
// io.Copy.
type StreamSink interface {
	Sink
	Begin(ctx context.Context, h *report.Header, w io.Writer) error
	Record(ctx context.Context, r *report.Record, w io.Writer) error
	End(ctx context.Context, t *report.Trailer, w io.Writer) error
}

// Publisher is optional. A sink that implements it also takes --report
// FORMAT with no path: it publishes the report itself, for example as a
// pull request comment, and returns where it went. Write still writes the
// same body to a file or to stdout.
type Publisher interface {
	Sink
	Publish(ctx context.Context, r Report) (string, error)
}

// PolicyDoc is one policy v2 document.
type PolicyDoc struct {
	// Name names the origin of the document, for example a file path.
	Name    string
	Content []byte
}

// PolicySource loads policy v2 documents.
type PolicySource interface {
	Policies(ctx context.Context) ([]PolicyDoc, error)
}

// Checker is optional. A plugin that implements it can refuse to run before
// the scan starts, for example a stub of a backend that does not exist yet.
// A sink that refuses makes the command exit with a usage error.
type Checker interface {
	Check() error
}

// Config is the plugin's own options section, plugins.<name>.options.
type Config interface {
	// Decode decodes the options into v. An unknown key is an error.
	Decode(v any) error
}

// Originer is optional. A Config that implements it names the source of an
// option, as "flag --cooldown-days" or "file config.yml". It gives "" for
// an option that no layer sets, which keeps the default of the plugin.
type Originer interface {
	Origin(key string) string
}

// Schemer is optional. A plugin that implements it adds its options to
// "vet config schema get".
type Schemer interface {
	OptionsSchema() []byte
}
