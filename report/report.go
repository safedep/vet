package report

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/model"
)

const (
	// SchemaVersion is the version of the report schema, not of vet. A
	// breaking change raises its major version and its URL. The rule starts
	// at the v2.0.0 release. The edge builds before it can change the schema.
	SchemaVersion = "1.0.0"

	// SchemaURL names the JSON Schema of this version.
	SchemaURL = "https://schemas.safedep.io/vet/report/v1/report.schema.json"

	// LineSchemaURL names the JSON Schema of one line of "-o jsonl".
	LineSchemaURL = "https://schemas.safedep.io/vet/report/v1/report-line.schema.json"
)

// Header is the first item of a report.
type Header struct {
	SchemaVersion string   `json:"schema_version"`
	Tool          Tool     `json:"tool"`
	Scan          ScanInfo `json:"scan"`
	// Controls names each control id of the scan, so a format can head the
	// findings of a control with its title. A report of an older vet has
	// none.
	Controls []ControlName `json:"controls,omitempty"`
}

// ControlName is the title of one control id.
type ControlName struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

// ControlTitle is the title of a control id, or the id when the header
// does not name it.
func (h *Header) ControlTitle(id string) string {
	for _, c := range h.Controls {
		if c.ID == id {
			return c.Title
		}
	}
	return id
}

// Tool names the program that wrote the report.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// ScanKind names the kind of scan.
type ScanKind string

const (
	ScanKindScan     ScanKind = "scan"
	ScanKindEndpoint ScanKind = "endpoint"
)

// ScanMode names how a scan treats the target.
type ScanMode string

const (
	ScanModeFull  ScanMode = "full"
	ScanModeDelta ScanMode = "delta"
)

// ScanInfo describes the scan that the report belongs to.
type ScanInfo struct {
	ID        string    `json:"id"`
	Kind      ScanKind  `json:"kind"`
	Mode      ScanMode  `json:"mode"`
	Target    string    `json:"target"`
	TargetKey string    `json:"target_key"`
	StartedAt time.Time `json:"started_at"`
	Continued bool      `json:"continued,omitempty"`
	BaseRef   string    `json:"base_ref,omitempty"`
	// GitRef is the branch or the tag that the target checks out, as
	// refs/heads/main or refs/tags/v1.2.0. It is empty for a detached HEAD
	// that the CI run does not name.
	GitRef string `json:"git_ref,omitempty"`
	// GitSHA is the commit that the target checks out.
	GitSHA string `json:"git_sha,omitempty"`
	// OriginURL is the origin of the git repository of the target, as
	// https://<host>/<owner>/<repo>, with no user name and no token.
	OriginURL string `json:"origin_url,omitempty"`
	// RepoPath is the directory of the target in its git repository, with
	// "/" between the parts. It is empty for the root of the repository.
	RepoPath string `json:"repo_path,omitempty"`
	// CI is the CI run of the scan, or nil outside a CI platform that vet
	// knows.
	CI *CIRun `json:"ci,omitempty"`
	// Reach says how far the scan traced the code of the target into its
	// vulnerable packages. A scan of an older vet has none.
	Reach *ReachInfo `json:"reach,omitempty"`
	// Crypto names the crypto profile and the rules version that judged
	// the crypto assets. A scan with no crypto profile has none.
	Crypto *CryptoInfo `json:"crypto,omitempty"`
	// Preset is the preset of vet scan --preset, or empty.
	Preset string `json:"preset,omitempty"`
	// Skipped names the enrichers that the config turned off, as insights
	// and malysis, so the checks that need their data did not run.
	Skipped []string `json:"skipped,omitempty"`
}

// CIRun is the CI run of a scan.
type CIRun struct {
	// Platform names the CI platform, such as github.
	Platform string `json:"platform"`
	// RunURL is the page of the run.
	RunURL string `json:"run_url,omitempty"`
	// PullRequest is the number of the pull request that the run builds,
	// or 0.
	PullRequest int `json:"pull_request,omitempty"`
}

// ReachLevel is how deep vet traces the code into a package.
type ReachLevel string

const (
	ReachOff ReachLevel = "off"
	// ReachImport finds the packages that the code imports.
	ReachImport ReachLevel = "import"
	// ReachFunction also follows the calls to the vulnerable functions.
	ReachFunction ReachLevel = "function"
)

// ParseReachLevel reads a reach level. Empty is ReachImport.
func ParseReachLevel(s string) (ReachLevel, error) {
	switch l := ReachLevel(s); l {
	case "":
		return ReachImport, nil
	case ReachOff, ReachImport, ReachFunction:
		return l, nil
	}
	return "", fmt.Errorf("reach level %q is not valid: use off, import or function", s)
}

// ReachStatus says whether the scan computed reach, and why not.
type ReachStatus string

const (
	ReachComputed ReachStatus = "computed"
	// ReachNotComputed is a scan with reach off or with code analysis off.
	ReachNotComputed ReachStatus = "off"
	// ReachNoSource is a target with no source code, such as a lockfile, an
	// SBOM, an image or a PURL.
	ReachNoSource ReachStatus = "no-source"
	// ReachUnavailable is a vet build with no code analysis.
	ReachUnavailable ReachStatus = "unavailable"
	// ReachFailed is a scan whose code analysis failed. The diagnostics say
	// why.
	ReachFailed ReachStatus = "failed"
)

// ReachInfo is the reach of a scan.
type ReachInfo struct {
	Level  ReachLevel  `json:"level" jsonschema:"enum=off,enum=import,enum=function"`
	Status ReachStatus `json:"status" jsonschema:"enum=computed,enum=off,enum=no-source,enum=unavailable,enum=failed"`
	// SymbolData marks a scan with Go or Rust code, which needs symbol
	// data. Symbols is the symbol data of the scan, or nil when the scan
	// read none.
	SymbolData bool          `json:"symbol_data,omitempty"`
	Symbols    *SymbolBundle `json:"symbols,omitempty"`
	// Roots are the entry points where the call graph search started, or
	// nil when the scan searched no call path.
	Roots *ReachRoots `json:"roots,omitempty"`
	// Sources counts the Go modules and Rust crates with a vulnerability
	// record whose code vet found on the disk, and those it did not find.
	Sources *ReachSources `json:"sources,omitempty"`
	// Versions are the versions of the code analysis, by component, as
	// codeusage, projectgraph and reach. A change of one can change a
	// reach.
	Versions map[string]string `json:"versions,omitempty"`
}

// ReachSources counts the dependency code of a call graph search.
type ReachSources struct {
	Found   int `json:"found"`
	Missing int `json:"missing"`
}

// MaxRoots bounds the entry points that a scan header lists. A project
// with many tests has thousands.
const MaxRoots = 1000

// ReachRoots are the entry points of the call graph search.
type ReachRoots struct {
	// Fallback marks a project where vet found no entry point. The search
	// then started from every exported function, and List is empty.
	Fallback bool `json:"fallback,omitempty"`
	// Total counts the entry points. List holds the first MaxRoots of
	// them, in function order.
	Total int          `json:"total"`
	List  []EntryPoint `json:"list,omitempty"`
}

// RootQuery is the kind of an entry point that the user names.
const RootQuery = "query"

// EntryPoint is one entry point of the call graph search.
type EntryPoint struct {
	// Function is the key of the function, as cmd/app/main.go//main.
	Function string `json:"function"`
	// Kind is main, manifest, framework, test, library-surface, or query
	// for an entry point that the user names.
	Kind string `json:"kind"`
	// Rule names the rule that marks the entry point.
	Rule string `json:"rule,omitempty"`
	File string `json:"file,omitempty"`
	Line int    `json:"line,omitempty"`
}

// SymbolBundle is the signed bundle of symbol records that a scan read.
type SymbolBundle struct {
	ID string `json:"id"`
	// SignedAt is the verified time of the signature, which is the time of
	// the last change of the records. A local bundle with no signature has
	// none. omitempty keeps the field optional in the schema.
	SignedAt time.Time `json:"signed_at,omitempty,omitzero"`
	Records  int       `json:"records"`
}

// Kind names the field that a record holds.
type Kind string

const (
	KindManifest   Kind = "manifest"
	KindPackage    Kind = "package"
	KindInventory  Kind = "inventory"
	KindFinding    Kind = "finding"
	KindDiagnostic Kind = "diagnostic"
	KindCapability Kind = "capability"
)

// Record holds exactly one of its fields. Kind names it.
type Record struct {
	Kind       Kind             `json:"kind"`
	Manifest   *model.Manifest  `json:"manifest,omitempty"`
	Package    *PackageEntry    `json:"package,omitempty"`
	Inventory  *InventoryItem   `json:"inventory,omitempty"`
	Finding    *finding.Finding `json:"finding,omitempty"`
	Diagnostic *Diagnostic      `json:"diagnostic,omitempty"`
	Capability *Capability      `json:"capability,omitempty"`
}

// PackageEntry is a package with the manifests that declare it. PURL
// follows the purl-spec type definition of the ecosystem. Uses is empty
// when each manifest declares the package with the same fields.
type PackageEntry struct {
	PURL        string       `json:"purl"`
	ManifestIDs []string     `json:"manifest_ids"`
	Uses        []PackageUse `json:"uses,omitempty"`
	model.Package
}

// PackageUse holds the fields of a package that change from one manifest
// to the next and that a policy rule reads.
type PackageUse struct {
	ManifestID      string       `json:"manifest_id"`
	Direct          bool         `json:"direct"`
	Dev             bool         `json:"dev,omitempty"`
	Change          model.Change `json:"change,omitempty"`
	PreviousVersion string       `json:"previous_version,omitempty"`
	Resolved        string       `json:"resolved,omitempty"`
}

func useOf(manifestID string, p *model.Package) PackageUse {
	return PackageUse{
		ManifestID: manifestID, Direct: p.Direct, Dev: p.Dev,
		Change: p.Change, PreviousVersion: p.PreviousVersion, Resolved: p.Resolved,
	}
}

// Merge adds the copy of the package in one more manifest. The entry keeps
// the most risk: the change of a manifest that adds or changes the
// package, direct when one manifest has it direct, and dev only when each
// manifest has it as dev. When the manifests disagree, Uses keeps the
// fields of each manifest, so a policy on a saved report reads them.
func (e *PackageEntry) Merge(manifestID string, p *model.Package) {
	use := useOf(manifestID, p)
	if len(e.Uses) == 0 && useOf(manifestID, &e.Package) != use {
		for _, id := range e.ManifestIDs {
			e.Uses = append(e.Uses, useOf(id, &e.Package))
		}
	}
	if len(e.Uses) > 0 {
		e.Uses = append(e.Uses, use)
	}
	e.ManifestIDs = append(e.ManifestIDs, manifestID)
	if !e.Change.Introduces() && p.Change.Introduces() {
		e.Change, e.PreviousVersion = p.Change, p.PreviousVersion
	}
	e.Direct = e.Direct || p.Direct
	e.Dev = e.Dev && p.Dev
}

// In returns the package as the manifest declares it.
func (e *PackageEntry) In(manifestID string) model.Package {
	p := e.Package
	for _, u := range e.Uses {
		if u.ManifestID == manifestID {
			p.Direct, p.Dev, p.Change, p.PreviousVersion, p.Resolved = u.Direct, u.Dev, u.Change, u.PreviousVersion, u.Resolved
			break
		}
	}
	return p
}

// InventoryKind names the kind of an inventory item.
type InventoryKind string

const (
	InventoryAITool       InventoryKind = "ai-tool"
	InventoryMCPServer    InventoryKind = "mcp-server"
	InventorySkill        InventoryKind = "skill"
	InventoryEditorPlugin InventoryKind = "editor-plugin"
)

// InventoryType is the type of an inventory item that the endpoint scanner
// finds. It is finer than InventoryKind, and SafeDep Cloud uses it.
type InventoryType string

const (
	InventoryTypeMCPServer        InventoryType = "mcp-server"
	InventoryTypeCodingAgent      InventoryType = "coding-agent"
	InventoryTypeAIExtension      InventoryType = "ai-extension"
	InventoryTypeCLITool          InventoryType = "cli-tool"
	InventoryTypeProjectConfig    InventoryType = "project-config"
	InventoryTypeBrowserExtension InventoryType = "browser-extension"
	InventoryTypeIDEExtension     InventoryType = "ide-extension"
	InventoryTypeAgentPlugin      InventoryType = "agent-plugin"
	InventoryTypeSkill            InventoryType = "skill"
)

// InventoryTypes returns every inventory type.
func InventoryTypes() []InventoryType {
	return []InventoryType{
		InventoryTypeMCPServer, InventoryTypeCodingAgent, InventoryTypeAIExtension, InventoryTypeCLITool,
		InventoryTypeProjectConfig, InventoryTypeBrowserExtension, InventoryTypeIDEExtension,
		InventoryTypeAgentPlugin, InventoryTypeSkill,
	}
}

// InventoryItem is a tool on a machine that is not a package of a manifest:
// an AI tool, an MCP server, an agent skill or an editor plugin (decisions P5).
type InventoryItem struct {
	Kind    InventoryKind `json:"kind"`
	Name    string        `json:"name"`
	Version string        `json:"version,omitempty"`
	Path    string        `json:"path,omitempty"`
	Client  string        `json:"client,omitempty"`
	Scope   string        `json:"scope,omitempty"`
	Type    InventoryType `json:"type,omitempty"`
	// Identity is the key of the item on its machine. The next audit gives
	// the same item the same key.
	Identity string `json:"identity,omitempty"`
	// Source is the key of the config file of the item. The items of one
	// file have the same key.
	Source string `json:"source,omitempty"`
	// User is the account whose home directory holds the item.
	User    *InventoryUser `json:"user,omitempty"`
	Enabled *bool          `json:"enabled,omitempty"`
	// MCPServer, Agent and Extension hold the data of their type.
	MCPServer *InventoryMCP       `json:"mcp_server,omitempty"`
	Agent     *InventoryAgent     `json:"agent,omitempty"`
	Extension *InventoryExtension `json:"extension,omitempty"`
	Change    model.Change        `json:"change,omitempty"`
	// Details holds the other data of the scanner, as text.
	Details map[string]string `json:"details,omitempty"`
}

// InventoryUser is an account on the machine.
type InventoryUser struct {
	Name string `json:"name"`
	UID  string `json:"uid,omitempty"`
}

// InventoryMCP is the config of an MCP server. It holds the names of
// the environment variables and of the headers, never their values.
type InventoryMCP struct {
	Transport        string   `json:"transport,omitempty"`
	Command          string   `json:"command,omitempty"`
	Args             []string `json:"args,omitempty"`
	URL              string   `json:"url,omitempty"`
	EnvNames         []string `json:"env_names,omitempty"`
	HeaderNames      []string `json:"header_names,omitempty"`
	AllowedTools     []string `json:"allowed_tools,omitempty"`
	AllowedResources []string `json:"allowed_resources,omitempty"`
}

// InventoryAgent is the config of a coding agent.
type InventoryAgent struct {
	PermissionMode   string   `json:"permission_mode,omitempty"`
	Model            string   `json:"model,omitempty"`
	InstructionFiles []string `json:"instruction_files,omitempty"`
	APIKeyEnvName    string   `json:"api_key_env_name,omitempty"`
}

// InventoryExtension is an IDE or AI extension. Ecosystem and Package name
// the registry package when a marketplace serves it.
type InventoryExtension struct {
	IDE       string          `json:"ide,omitempty"`
	Ecosystem model.Ecosystem `json:"ecosystem,omitempty"`
	Package   string          `json:"package,omitempty"`
}

// Capability is a behavior of the application that a code signature finds,
// such as a call to the SDK of an LLM provider. The capabilities of a scan
// are its xBOM. The ID is the signature id.
type Capability struct {
	ID          string       `json:"id"`
	Description string       `json:"description,omitempty"`
	Vendor      string       `json:"vendor,omitempty"`
	Product     string       `json:"product,omitempty"`
	Service     string       `json:"service,omitempty"`
	Tags        []string     `json:"tags,omitempty"`
	Change      model.Change `json:"change,omitempty"`
	// Occurrences are the calls that match the signature, at most a
	// bounded number of them.
	Occurrences []Occurrence `json:"occurrences"`
	// CryptoAssets are the crypto assets of a signature with a crypto
	// block, with every call of each asset.
	CryptoAssets []CryptoAsset `json:"crypto_assets,omitempty"`
}

// HasTag reports whether the signature of the capability has a tag.
func (c *Capability) HasTag(tag string) bool { return slices.Contains(c.Tags, tag) }

// minShortID is the length of a short finding id: "f-" and 8 hex digits.
const minShortID = 10

// ShortIDLength is the length of the shortest prefix that tells each
// finding id apart from the others, and at least ten characters. vet
// report finding show accepts the prefix.
func ShortIDLength(ids []string) int {
	sorted := slices.Clone(ids)
	slices.Sort(sorted)
	n := minShortID
	for i := 1; i < len(sorted); i++ {
		a, b := sorted[i-1], sorted[i]
		common := 0
		for common < min(len(a), len(b)) && a[common] == b[common] {
			common++
		}
		n = max(n, common+1)
	}
	return n
}

// ShortID cuts id to n characters.
func ShortID(id string, n int) string { return id[:min(n, len(id))] }

// The signature tags that set the kind of a capability, and the tag of a
// weak algorithm.
const (
	TagAI     = "ai"
	TagCrypto = "cryptography"
	TagWeak   = "weak"
)

// CapabilityKind groups the capabilities for a reader: the AI BOM, the
// CBOM and the rest.
type CapabilityKind string

const (
	CapabilityAI     CapabilityKind = "ai"
	CapabilityCrypto CapabilityKind = "crypto"
	CapabilityOther  CapabilityKind = "other"
)

// Name is the short name of the capability for a reader: the product and
// the service, or the id.
func (c *Capability) Name() string {
	switch {
	case c.Product == "":
		return c.ID
	case c.Service == "" || c.Service == c.Product:
		return c.Product
	}
	return c.Product + " " + c.Service
}

// DetailTags returns the tags other than the tag that sets the kind, as
// llm or hash.
func (c *Capability) DetailTags() []string {
	var out []string
	for _, t := range c.Tags {
		if t != TagAI && t != TagCrypto {
			out = append(out, t)
		}
	}
	return out
}

// Kind returns the group of the capability, from its tags.
func (c *Capability) Kind() CapabilityKind {
	switch {
	case c.HasTag(TagAI):
		return CapabilityAI
	case c.HasTag(TagCrypto):
		return CapabilityCrypto
	}
	return CapabilityOther
}

// CompareCapabilities orders capabilities for a reader: AI first, then
// weak crypto, then the other crypto, then the rest, each by id.
func CompareCapabilities(a, b *Capability) int {
	rank := func(c *Capability) int {
		switch c.Kind() {
		case CapabilityAI:
			return 0
		case CapabilityCrypto:
			if c.HasTag(TagWeak) {
				return 1
			}
			return 2
		}
		return 3
	}
	return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(a.ID, b.ID))
}

// Occurrence is one call in the source code that matches a signature.
type Occurrence struct {
	File     string `json:"file"`
	Line     int    `json:"line,omitempty"`
	Column   int    `json:"column,omitempty"`
	Language string `json:"language,omitempty"`
	// Callee is the name of the called function, as the call graph
	// resolves it, such as openai//OpenAI.
	Callee string `json:"callee,omitempty"`
	// Kind is "literal" when the occurrence is a Go composite literal of
	// the type, as tls.Config{}, and empty for a call.
	Kind string `json:"kind,omitempty"`
}

// DiagnosticLevel is the level of a diagnostic.
type DiagnosticLevel string

const (
	DiagnosticWarning DiagnosticLevel = "warning"
	DiagnosticError   DiagnosticLevel = "error"
)

// The diagnostic codes that a reader of a report acts on. They are part of
// the report contract. Other components keep their codes next to their
// code.
const (
	CodeExtractFailed     = "extract_failed"
	CodeUnknownEcosystem  = "unknown_ecosystem"
	CodeDeltaFailed       = "delta_failed"
	CodeEnrichUnavailable = "enrich_unavailable"
	CodeEnrichFailed      = "enrich_failed"
	// CodeEnrichNotSent is an enricher that did not check the packages of an
	// ecosystem, because vet does not send their names to SafeDep.
	CodeEnrichNotSent      = "enrich_not_sent"
	CodeControlUnavailable = "control_unavailable"
	CodeControlFailed      = "control_failed"
	CodeInvalidFinding     = "invalid_finding"
	// CodeBasePolicyInvalid is a pull request scan whose base policy does
	// not load while the change edits it. The gate applies no policy file.
	CodeBasePolicyInvalid = "base_policy_invalid"
	// CodeSourceFileMissing and CodeReachStopped are a code analysis that
	// stopped at its time budget. The report then misses the imports and
	// calls of some source files, or the function reach of some findings.
	CodeSourceFileMissing = "source_file_missing"
	CodeReachStopped      = "reach_stopped"
	// CodeModelLFSPointer is a Git LFS pointer in place of a model file.
	// vet checked no model bytes for it.
	CodeModelLFSPointer = "model_lfs_pointer"
)

// Diagnostic records an error or a limit that did not stop the scan, for
// example an enrichment backend that did not answer.
type Diagnostic struct {
	Level     DiagnosticLevel `json:"level"`
	Code      string          `json:"code"`
	Component string          `json:"component"`
	Message   string          `json:"message"`
	Count     int             `json:"count,omitempty"`
	// Change is the change of the file that the diagnostic is about, in
	// pull request mode.
	Change model.Change `json:"change,omitempty"`
}

// Trailer is the last item of a report.
type Trailer struct {
	Summary     Summary   `json:"summary"`
	Gate        Gate      `json:"gate"`
	RecordCount uint64    `json:"record_count"`
	FinishedAt  time.Time `json:"finished_at"`
}

// Summary counts the records of a report.
type Summary struct {
	Manifests    int                      `json:"manifests"`
	Packages     int                      `json:"packages"`
	Inventory    int                      `json:"inventory"`
	Capabilities int                      `json:"capabilities"`
	Findings     int                      `json:"findings"`
	Suppressed   int                      `json:"suppressed"`
	Diagnostics  int                      `json:"diagnostics"`
	BySeverity   map[finding.Severity]int `json:"by_severity"`
	ByFamily     map[finding.Family]int   `json:"by_family"`
}

// GateOutcome is the result of the gate.
type GateOutcome string

const (
	// GateNone means that the user set no gate.
	GateNone GateOutcome = "NONE"
	GatePass GateOutcome = "PASS"
	GateFail GateOutcome = "FAIL"
)

// FailOn is the --fail-on value of a gate: a severity, or attacks.
type FailOn string

// FailOnAttacks fails the gate on the findings of the attack controls, and
// on no other finding.
const FailOnAttacks FailOn = "attacks"

// FailOnValues returns each --fail-on value, attacks first.
func FailOnValues() []FailOn {
	out := []FailOn{FailOnAttacks}
	for _, s := range finding.Severities() {
		out = append(out, FailOn(s))
	}
	return out
}

// ParseFailOn reads a --fail-on value.
func ParseFailOn(v string) (FailOn, error) {
	f := FailOn(strings.ToLower(strings.TrimSpace(v)))
	if f == FailOnAttacks {
		return f, nil
	}
	if _, ok := f.Severity(); ok {
		return f, nil
	}
	return "", fmt.Errorf("unknown --fail-on value %q: use attacks, critical, high, medium, low or info", v)
}

// Severity returns the severity of a severity value. It is false for
// attacks.
func (f FailOn) Severity() (finding.Severity, bool) {
	s := finding.Severity(f)
	return s, s.Valid()
}

// Gate is the outcome of the gate and what decided it.
type Gate struct {
	Outcome    GateOutcome `json:"outcome"`
	FailOn     FailOn      `json:"fail_on,omitempty"`
	Policy     string      `json:"policy,omitempty"`
	Rules      []string    `json:"rules,omitempty"`
	FindingIDs []string    `json:"finding_ids,omitempty"`
	// PolicyChanged is true when a pull request scan reads its policy at
	// the base ref, and the change edits that policy. The gate uses the
	// base version.
	PolicyChanged bool `json:"policy_changed,omitempty"`
}

// ManifestRecord returns a record that holds a manifest.
func ManifestRecord(m *model.Manifest) Record { return Record{Kind: KindManifest, Manifest: m} }

// PackageRecord returns a record that holds a package entry.
func PackageRecord(p *PackageEntry) Record { return Record{Kind: KindPackage, Package: p} }

// InventoryRecord returns a record that holds an inventory item.
func InventoryRecord(i *InventoryItem) Record { return Record{Kind: KindInventory, Inventory: i} }

// CapabilityRecord returns a record that holds a capability.
func CapabilityRecord(c *Capability) Record { return Record{Kind: KindCapability, Capability: c} }

// FindingRecord returns a record that holds a finding.
func FindingRecord(f *finding.Finding) Record { return Record{Kind: KindFinding, Finding: f} }

// DiagnosticRecord returns a record that holds a diagnostic.
func DiagnosticRecord(d *Diagnostic) Record { return Record{Kind: KindDiagnostic, Diagnostic: d} }

// Validate checks that the record holds exactly the field that Kind names.
func (r Record) Validate() error {
	set := map[Kind]bool{
		KindManifest:   r.Manifest != nil,
		KindPackage:    r.Package != nil,
		KindInventory:  r.Inventory != nil,
		KindFinding:    r.Finding != nil,
		KindDiagnostic: r.Diagnostic != nil,
		KindCapability: r.Capability != nil,
	}
	n := 0
	for _, v := range set {
		if v {
			n++
		}
	}
	if n != 1 {
		return fmt.Errorf("record must hold exactly one field, got %d", n)
	}
	if !set[r.Kind] {
		return fmt.Errorf("record kind %q does not match its field", r.Kind)
	}
	if r.Finding != nil {
		return r.Finding.Validate()
	}
	return nil
}

// NewSummary returns an empty summary.
func NewSummary() Summary {
	return Summary{BySeverity: map[finding.Severity]int{}, ByFamily: map[finding.Family]int{}}
}

// Add counts one record in the summary.
func (s *Summary) Add(r Record) {
	if s.BySeverity == nil || s.ByFamily == nil {
		*s = mergeSummary(NewSummary(), *s)
	}
	switch r.Kind {
	case KindManifest:
		s.Manifests++
	case KindPackage:
		s.Packages++
	case KindInventory:
		s.Inventory++
	case KindCapability:
		s.Capabilities++
	case KindDiagnostic:
		s.Diagnostics++
	case KindFinding:
		if r.Finding.Suppressed() {
			s.Suppressed++
			return
		}
		s.Findings++
		s.BySeverity[r.Finding.Severity]++
		s.ByFamily[r.Finding.Family]++
	}
}

func mergeSummary(dst, src Summary) Summary {
	dst.Manifests, dst.Packages, dst.Inventory, dst.Capabilities = src.Manifests, src.Packages, src.Inventory, src.Capabilities
	dst.Findings, dst.Suppressed, dst.Diagnostics = src.Findings, src.Suppressed, src.Diagnostics
	for k, v := range src.BySeverity {
		dst.BySeverity[k] = v
	}
	for k, v := range src.ByFamily {
		dst.ByFamily[k] = v
	}
	return dst
}

// ErrIncomplete reports a stream whose record count does not match its trailer.
var ErrIncomplete = errors.New("report stream is incomplete")
