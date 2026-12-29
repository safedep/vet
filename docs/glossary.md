# Glossary

The terms of vet v2. Code, comments, flags, report fields, docs and commit messages use these words.

- Read this file before you add a type, a package, a flag, a report field or a plugin. If a term here
  covers your concept, use it and its code. Do not add a second word or a second type for it.
- When a change adds a concept, or overrules a term, update this file in the same pull request.

A definition says what the term **is**, and names the code that owns it. When several words exist
for one concept, this file picks one and puts the rest under `_Avoid_`. General programming terms
do not belong here.

## Packages

**Ecosystem**:
The namespace that a package name and version belong to, as a person writes it in a flag, a config
key, a policy or a report: `npm`, `pypi`, `maven`, `go`, `cargo`, `rubygems`, `nuget`, `packagist`,
`pub`, `github-actions`, `terraform-provider`, `vscode`, `openvsx`, `huggingface`. `model.Ecosystem`
holds it.
`dry/api/pb` owns the names, and each name maps to one `packagev1.Ecosystem`.
`internal/plugins/internal/egress` decides the ecosystems whose package names vet sends to SafeDep.
`egress.Wire` builds the wire form of a package only for those ecosystems. vet sends no `huggingface` name today, because SafeDep has no data about models yet.
_Avoid_: package manager, registry, PURL type (a PURL type such as `pip` or `golang` is an input alias)

**Package version**:
The identity of one version of one package. It holds the raw form and the canonical form.
`model.PackageVersion` in [`model/package_version.go`](../model/package_version.go) is the only
type for it, and `model` is the only package that imports the identity rules of `dry/api/pb`. It is
not comparable with `==`. Compare with `Equal`, `SamePackage` or `Compare`.
_Avoid_: package id, PackageID, coordinates, name@version strings

**Raw form**:
The name and the version as the manifest writes them, such as `Zope.Interface` and `1.0.0.0`.
`RawName` and `RawVersion` return them. vet shows the raw form to a person and sends it to remote
APIs with `RawProto`. Only the API clients call `RawProto`.
_Avoid_: original name, display name

**Canonical form**:
The name and the version under the rule of the ecosystem, such as `zope-interface` and `1.0` for
PyPI. `Name` and `Version` return them. Logic and policy compare the canonical form.
_Avoid_: normalized name

**Package key**:
The comparable string form of a package version: ecosystem, rule version, canonical name and
canonical version. `model.PackageKey`, from `PackageVersion.Key()`. Maps, database rows and finding
ids use it. **Name key** (`NameKey()`) is a package key with no version. It groups the versions of
one package.
_Avoid_: PURL as a key (a name can form no PURL, and the PURL is for display and the wire)

**PURL**:
The package URL of a package version, from `PackageVersion.PURL()`. It follows the purl-spec type
definition of its ecosystem. It keeps the version as the manifest writes it, so `0.1.0` stays `0.1.0`
for PyPI. It is for display, for report fields and for formats such as SARIF and CycloneDX. It can be
empty. Never compare it and never use it as a map key. `internal/archtest` fails on both.
`PackageVersion.CanonicalPURL()` is the PURL of the canonical name and version. Only the target key
of a PURL target uses it.

**Package**:
One package version that a manifest declares or resolves, with the data that the enrichers add.
`model.Package` holds the identity (`ID`), `Direct`, `Dev`, `Local`, `Change`, the lockfile facts
(`Line`, `Resolved`, `Integrity`) and the data fields (`Insight`, `PreviousInsight`, `Malware`,
`Usage`). A nil data field means the data source did not answer.
_Avoid_: dependency (as a type name), component

**Local package**:
A workspace, path or editable package. It is not a registry package, and no enricher looks it up.
`Package.Local`. One manifest can build a package that another manifest takes from a registry. The
package record keeps the flag of its first manifest. `state.Scan.LocalPackages` gives the flag of each
manifest.
_Avoid_: internal package (see dependency confusion), project package

**Manifest**:
One file or input that declares packages: a lockfile, a dependency manifest, a workflow, an SBOM, an
image, a PURL, the endpoint, an agent config file or a file that hides code. `model.Manifest` holds its path, kind,
extractor, packages and optional graph. Its id is `m-` plus 12 hex characters of the path and the
extractor.
_Avoid_: lockfile (when you mean any manifest), dependency file

**Manifest kind**:
What a manifest is: `lockfile`, `manifest`, `workflow`, `sbom`, `image`, `purl`, `endpoint`,
`agent-config`, `file`, `model`, `installed`. `model.ManifestKind`. The value `manifest` means a file of declared
dependencies with no lockfile, such as `package.json` in manifest mode. A lockfile in the folder of the
file or in a parent folder up to the root of its Git repository locks the file, and the file then gives
no package (`manifestmode.Locked`). A `workflow`, `agent-config` or
`file` manifest can hold no package, because its controls read the file. A `file` manifest exists only
for a file with a sign of hidden code: the extractor gives `scalibr.ErrNoManifest` for a clean file, so
a clean file adds nothing to the report. A `model` manifest is one model file of the target, such as
a GGUF file or a pickle, and holds no package. The `model/file` extractor gives it, and the `model`
control reads the file. A `file` manifest does not fit, because it means a file with a sign of hidden
code. An `installed` manifest is the
metadata of a package on disk, such as `node_modules/left-pad/package.json`, or a Go binary.

**Package selection**:
Where a scan finds packages: `declared` (the lockfiles and the manifests), `installed` (the
packages on disk) or `all`. `model.Packages`, the `--packages` flag and the `scan.packages` config
key. A directory defaults to `declared`, an image to `all`. For the project folders of
`vet endpoint audit`, the `endpoint.packages` config key sets it, and no selection reads only the
files of the controls. `internal/plugins/extractors/installed`
holds the extractors of installed packages.
_Avoid_: mode (a scan mode is full or delta)

**Package origin**:
Where the manifest of a package found it: `declared` or `installed`. `model.ManifestKind.Origin`, and
`package.origin` in the policy input. The packages of an `installed` or an `endpoint` manifest are
installed. The others are declared.

**Dependency graph**:
The edges between the packages of one manifest. Its roots are the direct dependencies. `model.Graph`
keys its nodes by package key, so two spellings of one version are one node. An extractor gives the
graph of a lockfile. A `plugin.Grapher` gives the graph of a manifest that its extractor gives with
none: the `codeusage` enricher reads the **module graph** of a `go.mod` from the Go files on the disk
with `safedep/code/modgraph`. It is a graph of imports (`Graph.Imports`): its roots are the modules
that the code of the `go.mod` imports, and an edge is an import of one module by another. A root
that only test files import is a **test root** (`Graph.AddTestRoot`). In a
`go.work` **workspace**, the build list is that of the workspace, and another module of the workspace
passes on the imports of its code. An **open node** is a package whose dependencies vet does not know,
such as a Go module with no source on the disk. It may depend on any package (`Graph.MarkOpen`,
`Graph.MayReach`).
_Avoid_: tree

**Replaced module**:
A Go module that a `replace` directive of `go.mod` puts in place of another. The manifest lists the
replacement, and `model.Package.Replaces` holds the module path that the code imports.

## Scans

**Target**:
What the user names for a scan: a directory, a git URL, an image, an SBOM file or a PURL. `vet endpoint
audit` has the machine as its target. The **target label** is the target as the user typed it. The
**target key** is the canonical form that groups the scans of one target, such as an absolute path,
`git:github.com/owner/repo`, `image:...`, `purl:...` or `endpoint:<hostname>`. `plugin.Artifact.Label`
and `plugin.Artifact.Key` hold them.
_Avoid_: source (when you mean what the user typed), project, repository

**Source**:
The plugin that reads a target and yields its artifacts: `dir`, `git`, `image`, `sbom`, `purl` and
`endpoint`. `plugin.Source`. `sources.Detect` picks the source from the target.
_Avoid_: input, provider

**Artifact**:
One input that a source yields for a scan: a directory, an image, an SBOM, a PURL or the endpoint.
`plugin.Artifact` and `plugin.ArtifactKind`. A git repository yields a directory artifact. A source
can put manifests and inventory items in the artifact itself.
_Avoid_: target (when you mean the input that the source yields)

**Scan**:
One evaluation of one target, saved under one scan id in one scan file and one row of the scan
index. A scan can span several process runs when vet continues it. `report.ScanInfo` describes it in
a report.
_Avoid_: run (a run is one process execution of a scan), job, analysis

**Scan kind**:
What a scan looks at: `scan` (a project) or `endpoint` (this machine). `report.ScanKind`.

**Scan mode**:
How a scan treats the target: `full` or `delta`. `report.ScanMode`. **Pull request mode** is the
user-facing name of `delta`. A scan is in pull request mode when it has a base ref.
_Avoid_: diff mode, `--mode` (that flag sets the messaging mode)

**Base ref**:
The git ref that pull request mode compares the target with: `--base-ref` and `ScanInfo.BaseRef`.
The engine reads the manifests at the base ref, and caches that **base extraction** in
`<state dir>/bases`.
_Avoid_: base (alone), base branch

**Origin URL**:
The `origin` remote of the git working tree of the target, as `https://<host>/<owner>/<repo>` with no
user name and no token: `ScanInfo.OriginURL`, from `git.OriginURL`. SafeDep Cloud finds the project of
a scan by it.
_Avoid_: remote, repository URL (the target of the git source)

**Repo path**:
The directory of the target in its git repository, with `/` between the parts: `ScanInfo.RepoPath`. It
is empty for the root of the repository.

**Change**:
How pull request mode saw a package, a manifest, an inventory item or a capability change against the
base ref: `ADDED`, `UPGRADED`, `DOWNGRADED`, `MODIFIED`, `REMOVED`, `UNCHANGED`, or empty in a full
scan. `model.Change`. `MODIFIED` means the same version with another resolved URL, integrity or local
mark. A change **introduces** content when it is `ADDED`, `UPGRADED`, `DOWNGRADED` or `MODIFIED`
(`Change.Introduces`). Pull request mode keeps only the findings on introduced content. In this mode
`Manifest.Base` holds the tree of the base commit, so a control can read the base version of a file and
tell what the change brings in. The change of a manifest says nothing about another file that a
finding names, such as a file that a build config loads. The engine keeps a finding on such a file when
the change edits the file, or when the control sets `Finding.Change` to a change that introduces content.
_Avoid_: diff, delta status

**Previous version**:
The base version of an upgraded or downgraded package. `Package.PreviousVersion`, with its data in
`Package.PreviousInsight`. It is not a previous scan.
_Avoid_: prior version, old version

**Stage**:
One step of the engine: `extract`, `enrich`, `evaluate` and `report`. The scan file records the
state of each stage. **Finalize** is not a stage. It is the hook (`engine.Finalizer`) that applies the
policy after the stages.
_Avoid_: phase (the plan uses phase for its work items), step (the view's line for a stage)

**Work**:
Long work of an enricher that a scan waits for, such as the code index and the call graph search.
`plugin.Work`. An enricher reports it through `plugin.WorkReporter`, and the view shows its run time
against its budget, so a long wait does not look like a stopped scan.
_Avoid_: activity, task, phase

**Batch**:
The packages that one enricher call gets: at most `BatchSize`, default 100, in package key order. Each
batch commits in its own transaction, so an interrupted scan keeps the batches that finished.

**Continue**:
What `vet scan` does with a stopped scan of the same target. It keeps the work that finished, when
the options hash and the vet version match and the scan is younger than `state.continue_within`.
vet looks only at the newest scan of the target. A newer scan supersedes a stopped scan.
`--resume` takes the newest stopped scan, also when a newer scan exists.
`--resume` continues a stopped scan of any age. `--fresh` always starts a new scan.
_Avoid_: retry, restart. Use stopped or interrupted for the scan, and `interrupted` for the index status.

**Fail open**:
The rule that a scan goes on when a remote backend does not answer. The plugin returns
`plugin.ErrUnavailable`, the scan records a diagnostic, and the controls that need that data report
nothing. `--strict` turns any diagnostic into exit 3.
_Avoid_: best effort, soft fail

**Diagnostic**:
An error or a limit that did not stop the scan, with a level (`warning` or `error`), a code, a
component and a count. `report.Diagnostic`. In pull request mode, a parse error also has the change
of its file. The codes that a reader of a report acts on are constants in `report`, such as
`report.CodeEnrichUnavailable` and `report.CodeBasePolicyInvalid`. Each other code is a constant
next to the code that records it, such as `policy.CodeRuleFailed`.
_Avoid_: warning (as a type), error record, issue

## Data

**Enricher**:
The plugin that adds data to a batch of packages: `insights`, `malysis`, `codeusage` and
`actionrefs`. `plugin.Enricher`. Each enricher has a **version** that changes when its mapping
changes, so the enrichment cache drops old results. Each enricher sets one field of
`model.Enrichment`, which `model.Package` embeds. The engine, the scan file and the enrichment cache
copy the data through that struct.
_Avoid_: analyzer, fetcher, provider

**Insight**:
The package data from SafeDep Insights v2: vulnerabilities, licenses, publish dates, deprecation,
provenance, OpenSSF Scorecard, source repository, stars, downloads and the latest version.
`model.Insight`, set by the `insights` enricher.
_Avoid_: metadata, package info

**License expression**:
The license of a package as an SPDX license expression (SPDX 2.3 Annex D), such as `MIT OR
Apache-2.0`. `spdxlicense.Parse` builds it from the declared license values of a package and joins
two or more values with `AND`. `spdxlicense.Policy` checks it against the allow and the deny list of
the license control. `spdxlicense.Equal` compares the canonical form of two licenses. The rules are in
`dry/policy/spdxlicense`, which holds the one copy of the SPDX rules that the cloud policy uses. See the
spec `docs/specs/2026-11-07-policy-vulnerability-and-license-rules-design.md` in
`safedep/control-tower`.
_Avoid_: license string (a string compare misses `GPL-3.0` and `GPL-3.0-only`)

**SafeDep Threat Intel**:
The user-facing name of the malware verdict service. `model.MalwareAnalysis` holds its verdict on
`Package.Malware`. Malysis is the internal name. The enricher, the package and the config key keep the
name `malysis`. The evidence source is `threat-intel`.
_Avoid_: Malysis in user-facing text, malware scanner

**Enrichment cache**:
The shared SQLite file `cache.db` in the cache directory that keeps enricher results, keyed by package
key, enricher and enricher version. `state.Cache`. The `cache.*` config keys and `--no-cache` set it. An
enricher can keep a result out of it, so the next scan asks again: a malware verdict that is not ready,
or an Insights answer with no publish date. `engine.Enricher.Keep`.
_Avoid_: cache (alone, when the base cache or the config section could be meant)

**Gap**:
A missing backend contract that limits a control or a plugin, numbered G1 to G11. The vet v2 plan in
`safedep/control-tower` holds the gap table. A code comment names the gap where the code works around
it, as in `// gap G2: ...`.
_Avoid_: TODO, limitation

**Impostor commit**:
A commit that an action pins with a SHA, and that no branch and no tag of the named repository
contains. GitHub serves each commit of a fork network through each repository of the network, so the
commit can come from a fork. `model.ActionCommit` on `Package.Action`, set by the `actionrefs`
enricher. The `impostor-commit` control reports it.
_Avoid_: fork commit, orphan commit, dangling commit

**Actions lockfile**:
The GitHub Actions lockfile, `.github/workflows/actions.lock`, that `gh actions-lock` writes. For each
workflow that it lists, GitHub runs each step action at the commit that it records, and fails the run
when a step action has no entry. `internal/github/actionslock` reads it with the parser of GitHub.
When vet trusts it, `unpinned-action` accepts a tag that it locks for a listed workflow.
_Avoid_: workflow lockfile, lockfile (a manifest kind)

**Code usage**:
The evidence that the target's code imports a package, and in which files. `model.Usage`, set by the
`codeusage` enricher. `Usage.Imports` holds the import line of each file, and `Usage.TestOnly` marks a
package that only test files import. `Usage.Calls` holds the calls into the package, and
`Usage.Dynamic` the dynamic sites of the files that import it, such as eval or an import by a
computed name. The engine adds it to package findings as evidence. It is
import-level evidence, not call-graph reachability.
_Avoid_: reachability (except in "reachability annotation"), usage graph

**Reach**:
How far the code of the project reaches the package of a vulnerability finding. `finding.Reach`,
set by the engine from the code usage, the dependency graph and the call path. The levels are
`called`, `not-called`, `imported`, `unused` and `unknown`. A reach that vet cannot prove names its
cause, and a report never shows it as safe. A **reach level** is how deep vet looks: `off`, `import`
or `function` (`report.ReachLevel`). The scan header records the level, whether the scan computed
reach, and what the call graph search read in `report.ReachInfo`.
_Avoid_: reachability (for the field), usage (for the level)

**Call path**:
The chain of calls from an entry point to a fix site, in the call graph of the project and of the
dependency code. `finding.Reach.Path` holds it as `model.PathHop` values, and `model.FunctionReach`
holds the answer of the search for one symbol record. A finding with a call path is `called`.
_Avoid_: trace, stack (a call path is static)

**Entry point**:
A function where the call graph search starts: a main function, a framework handler, a test, the
exported surface of a library, or a function that `--entrypoint` names. `report.EntryPoint`, listed
in `report.ReachRoots` and by `vet report root list`. safedep/code calls it a root.
_Avoid_: source (safedep/code uses that word for a named entry point)

**Reach corpus**:
The synthetic Go, Rust and Python projects in `test/reach` with the truth of each call, and the release bar
of reach: no false `called` and no missed call where vet says `not-called`. A **weak path** is a
call path with a call that the graph only guesses. The engine keeps its finding `imported`.
_Avoid_: benchmark (the corpus is a gate)

**Dependency unit**:
The source code of one Go module, Rust crate or Python distribution on the disk, in `vendor`, in the
module or crate cache, or in the site-packages directory of a virtual environment, with its unit
key, as `go:golang.org/x/net@v0.20.0` or `pypi:requests@2.31.0`. `codeusage.Unit`. The call graph
links the units of the imported packages with a symbol record. vet never downloads one.
_Avoid_: dependency source (for the type)

**Symbol data**:
The records of the functions that hold the vulnerable code of an advisory, from the signed bundle of
`safedep/vuln-symbols`. `internal/symbols` reads it through the SDK, and `model.Usage.Symbols` holds
the records of a package. A **fix site** is one such function. A record is `exact` when its list of
fix sites is complete and `broad` when it can miss some.
_Avoid_: vulnerable symbols (for the records), signatures (that word names a code signature)

**Code index**:
The index of each source file of a target, from the indexer of `safedep/code`, with the usage and the
signature matches of the file. It lives in the `code_graph` module of `cache.db`. Its key holds the
path and the content hash of the file and the versions of the index, the grammar and the analysis, so
a second scan parses only the changed files. Retention deletes a file that no
scan read for 30 days.
_Avoid_: code cache, AST cache

**Signature**:
A rule that names a call in source code, such as a call to the OpenAI client. The `codeusage` enricher
embeds the signatures as YAML under `signatures/`. A **match** is one call that hits a signature.
_Avoid_: pattern, rule (when you mean a signature)

**Capability**:
A behavior of the application that a signature finds, with each matched call as an **occurrence**.
`report.Capability` and `report.Occurrence`. Its id is the signature id. Tags (`ai`, `cryptography`,
`weak`) give it a capability kind: `ai`, `crypto` or `other`. The occurrence kind is `literal` for a Go
composite literal, as `tls.Config{}`, and empty for a call. A capability of a signature with a crypto
block also holds its crypto assets (`Capability.CryptoAssets`).
_Avoid_: feature, signature (when you mean the result)

**xBOM**:
All the capabilities of a scan. The **AI BOM** is the capabilities with the `ai` tag. The **CBOM** is
the capabilities with the `cryptography` tag, which the CycloneDX format writes as cryptographic
assets.
_Avoid_: SBOM (an SBOM lists packages)

## Findings

**Control**:
A plugin that evaluates one manifest with its packages and returns findings. `plugin.Control`, built
in under `internal/plugins/controls`. A **control id** is one kind of finding that a control emits,
such as `unpinned-action` or `typosquat`. One control emits one or more control ids, and
`plugin.Describer` lists them as `plugin.ControlInfo`. An **application control**
(`plugin.ApplicationControl`) also evaluates the application once per scan.
_Avoid_: check (a doctor check or a Scorecard check), rule (a policy rule), analyzer, filter

**Control catalog**:
The list of controls and their phases in the vet scanning program design in `safedep/control-tower`.
Package docs cite it as "control catalog, phase N".

**Family**:
The group of a control id for the report summary: `malware`, `vulnerability`, `cooldown`,
`workflow`, `lockfile`, `agent-config`, `hidden-code`, `ai-bom`, `model`, `license`, `hygiene`,
`reputation`, `policy`, `crypto`. The `policy` family holds the findings of package rules. The
`crypto` family holds the findings of the crypto assets that a crypto profile judges. The `model` family
holds the attacks in a model file. A CVE of a model loader stays in the `vulnerability` family.
`finding.Family`. A family is not a control name. The `hygiene` control emits the `license` family,
for example.
_Avoid_: category, type

**Finding**:
One problem that a control found. `finding.Finding` is the one struct for every control. Build it with
`finding.ForPackage`, `ForFile`, `ForManifest` or `ForApplication`.
_Avoid_: issue, violation, alert, result

**Finding id**:
The stable id of a finding: `f-` plus 16 hex characters of a hash over the control id, the subject and
the **finding key** (`finding.Key`: a discriminator such as the advisory id, and an occurrence count).
The hash leaves out the line, the severity, the text and the vet version, so the id stays the same
across scans. A **short id** is a prefix of at least 10 characters.
_Avoid_: finding hash, fingerprint

**Subject**:
What a finding is about: exactly one of a package (in one manifest), a file, a manifest or an
application. `finding.Subject` and `finding.SubjectKind`. The **locus** (`finding.Locus`) is the place
in a file: path, lines and snippet.
_Avoid_: target, resource, location (when you mean the subject)

**Severity**:
How bad a finding is: `critical`, `high`, `medium`, `low`, `info`. `finding.Severity`. A control id
has a default severity in `ControlInfo`. A finding can differ.
_Avoid_: priority, level

**Confidence**:
How sure the control is: `high`, `medium`, `low`. `finding.Confidence`, default `high`.

**Evidence**:
One fact that supports a finding, with its source, such as `threat-intel` or `codeusage`.
`finding.Evidence`.

**Remediation**:
How the user fixes a finding: a summary, and optionally a fixed version or a command.
`finding.Remediation`.
_Avoid_: advice, fix (as a type; `vet fix` is a command)

## Policy and gate

**Policy**:
A version 2 YAML document of rules and suppressions. `internal/policy`. A **policy source**
(`plugin.PolicySource`) loads policy documents: the `file` source and the `tenant-policy` cloud plugin.
A **policy name** with no separator and no extension resolves to `<config dir>/policies/NAME.yml`.
_Avoid_: filter suite, policy file (when a policy source is meant)

**Rule**:
A policy entry with an id, a CEL condition (`when`) and an action: `fail` or `warn`. `policy.Rule`.
A rule that reads `package` and not `finding` is a **package rule** (`policy.ScopePackage`). It runs
on each package, and a match makes a finding with the control id `policy` (`policy.RuleControl`) and
the family `policy`. Every other rule runs on each finding (`policy.ScopeFinding`).
The CEL input is `finding`, `package` and `manifest` (`policy.Input`). `package.is(name)`, which also takes a glob, and
`package.version_cmp(version)` compare under the rule of the ecosystem. With no version order,
`version_cmp` gives no answer, and a condition that needs the answer does not match. A **broken rule** is a fail rule
that errors at evaluation, and it fails the gate. A rule can have a `help` text and a `link`, which
the report shows on each finding that the rule matches.
_Avoid_: filter, check, control

**Package pattern**:
A PURL that selects packages, in a suppression or in the `skip` option of `dependency-cooldown`.
`model.PackagePattern`. A PURL with no version selects each version. A name with `*`, `?` or `[` is a
glob, and `*` also matches a `/`, so `pkg:golang/buf.build/gen/go/acme/*` selects each module under
that path. The literal parts fold under the rule of the ecosystem. A pattern has no qualifiers. A
glob suppression must name a control.
_Avoid_: wildcard PURL

**Suppression**:
A policy entry that hides a finding from the gate, selected by finding id, PURL, control id or path,
with a required reason and an optional expiry. A path needs a control id. `policy.Suppression`. The finding keeps a
`finding.Suppression` record and stays in the report. An expired suppression matches nothing and adds
a diagnostic.
_Avoid_: exception, ignore, waiver, allowlist

**Gate**:
The pass or fail decision of a scan: `NONE` (no gate set), `PASS` or `FAIL`, with the severity, the
policies, the rules and the finding ids that decided it. `report.Gate`. `--fail-on SEVERITY` or
`--fail-on attacks` sets the `report.FailOn` part, and policy fail rules set the rule part. A plain
scan has no gate and exits 0. A failed gate exits 1.
_Avoid_: threshold, build breaker

**Gate record**:
What the gate did with one finding. `finding.GateRecord`, the `gate` object of a finding in the
report. Its `action` is `fail` or `warn`. It names the policy rules that matched with that action, the
fail rules that did not evaluate (`broken`) and the `--fail-on` value that failed the finding, with the
`help` and the `link` of the first rule. The PR comment, the markdown report, the terminal table and
`vet report finding show` show it as "Blocked by" or "Warned by". A suppressed finding has no gate
record.
_Avoid_: verdict (the result of a malware analysis), policy rule (the rule itself)

**Attacks gate**:
The gate of `--fail-on attacks`. It fails on an unsuppressed finding of an attack control, and each
other finding warns. `plugin.ControlInfo.Attack` marks the attack controls. `docs/policy.md` shows the
list. It is the default gate of the vet GitHub Action.
_Avoid_: malware-only mode, safe mode

**Attack finding**:
A finding of an attack control. The engine sets `finding.Finding.Attack` from the control info, so a
control cannot mark its own finding. The attacks gate and the reports read the field, not a list of
control ids.

**Technique**:
An attack technique that vet detects, and the unit of a detection contribution: a Go detector, its
MITRE ATT&CK ids and the evasion corpus groups that test it. `internal/technique` is the registry.
An attack control names its technique in `plugin.ControlInfo.Technique`, and the engine copies the
ATT&CK ids to `finding.Attack.MITRE`.
_Avoid_: signature, indicator, rule (a policy rule)

## Reports and output

**Report**:
The stream that a scan produces: a header, then records, then a trailer. The `report` package owns the
types and the JSON Schema (`schema/`). `plugin.Report` is the read view of a completed scan. The report
stream is the public contract. The scan file is not.
_Avoid_: result, output (when you mean the report)

**Record**:
One item of a report: exactly one of a manifest, a package entry, an inventory item, a capability, a
finding or a diagnostic. `report.Record` and `report.Kind`. The **header** (`report.Header`) and the
**trailer** (`report.Trailer`, with the summary and the gate) frame the records.

**Report format**:
One way to write a report, provided by one sink plugin: `table`, `plain`, `json`, `jsonl`, `markdown`,
`sarif`, `cyclonedx`, `gitlab`, `bitbucket`, `cloud` and `pr-comment`. The format name is the sink
name. `-o FORMAT` writes to stdout, and `--report FORMAT=PATH` writes to a file. A **sink**
(`plugin.Sink`) is the plugin. A **publisher** (`plugin.Publisher`) is a sink that also takes
`--report FORMAT` with no path, and sends the report to a place of its own, such as a pull request.
_Avoid_: reporter, exporter

**Cloud report**:
The report of a scan in the contract that SafeDep Cloud imports: a header frame, record frames and a
trailer frame, in one gzip stream. The `cloud` format writes it (`internal/plugins/cloud/report`, the
only package that imports the contract). Its trailer holds a content digest of the records, which
SafeDep Cloud computes again. `--report cloud` sends it: Begin, a PUT of the stream to a signed URL,
then Complete (`CloudReportService`).
_Avoid_: cloud export, upload format

**Printer format**:
The output format of a command that prints data but no report, such as `vet report list` or `vet
doctor`: `table`, `plain`, `json`, `jsonl`. `internal/tui/printer`. It is not a report format.

**Messaging mode**:
How vet writes messages to stderr: `rich`, `plain` or `agent`, with `auto` to detect it. `--mode` and
`output.mode`. vet picks `agent` when it runs under an AI agent.
_Avoid_: scan mode, output mode (when you mean the messaging mode)

**Glyph set**:
The marks that join, cut and start the lines of the terminal: a separator, an ellipsis and a step
mark. `glyph.Set` in `internal/tui/glyph`, from `glyph.For(mode)`. Only the rich messaging mode gets
Unicode marks. The plain and agent modes get ASCII marks. Only `internal/view` and `internal/tui`
use a glyph set. A report format writes ASCII text. Only `internal/tui/glyph`, `internal/tui/progress`
and `internal/tui/banner` hold a Unicode literal. `internal/archtest` checks both rules.
_Avoid_: icons (dry/tui calls its status marks icons), symbols

**Data mode**:
The output mode of report data and printer data: the messaging mode, but plain in place of rich
unless the data goes to stdout and stdout is a terminal. `output.DataMode`. A file or a pipe gets
ASCII while stderr is a rich terminal. The runner gives it to a report format with `sinks.WithMode`,
and `internal/tui/page` draws the table format for it.
_Avoid_: output mode (when you mean the data mode)

**View**:
The stderr text of a scan: the step lines, the progress, the diagnostics, the gate line and the next
steps. `internal/view`. The report goes to stdout through a sink, never through the view.

## CI

**CI context**:
The CI run that runs vet: the platform, the repository, the links and the change that it builds.
`ci.Context`, from `ci.Detect`. The change (`ci.Change`) is a pull request, with its number, its base
and head commits, and whether it comes from a fork. A push and a schedule have no change. The header
of a scan records the platform, the run URL and the pull request number as `report.CIRun`. vet reads
GitHub Actions from its event, and GitLab CI, Jenkins, Azure Pipelines and Buildkite from the
variables that each one documents (one table in `internal/ci`). Only GitHub Actions gives the base
and head commits and the fork of a pull request.
_Avoid_: CI environment, build info

**Pull request comment**:
The one comment that the `pr-comment` publisher posts on a pull request and edits on each push. A
marker at the start finds it, and a key keeps apart the comments of two vet steps.
`internal/plugins/sinks/prcomment`. An **adapter** (`ci.Commenter`) writes it to one platform:
`githubci` with the token of the run, or `ghcp` through the comment proxy.
_Avoid_: PR bot, sticky comment, review

**Declaration**:
The field of a project file that sets the version of a package that a lockfile records but does not
declare. The pnpm extractor gives pnpm, and each package that pnpm installs for itself, the
`"packageManager"` field of package.json. A fix edits that field. `model.Package.Declared`, a
`model.Declaration`.
_Avoid_: fix site, origin

**Finding group**:
The findings of one cause: one control, one gate record, one fix and one file to edit. The pull request comment shows
each group once, as a card or a line, and counts groups as "causes". The **lead** names the group: a
direct dependency, else the shortest name, else the first PURL. An attack finding, and a finding with no
fix, is a group of its own. `render.Group`, from `render.Groups`, in
`internal/plugins/internal/render`. The **wait end** (`Remediation.WaitUntil`) of a group is the
latest end of a wait of its findings, as the end of a cooldown.
_Avoid_: bucket, cluster, issue

**Blocking finding**, **finding to review**:
A blocking finding fails the gate: its id is in the `finding_ids` of the gate. A finding to review does
not fail the gate, and is an attack finding or a critical or high finding. The other findings of a
report go to a closed list. `overview.Sections` splits the findings. The pull request comment and the
markdown report read it.
_Avoid_: failing finding, important finding

**Upgrade**:
The version of one package that fixes its findings: the highest fixed version of the findings, or the
latest version for a vulnerability with no fixed version. `overview.Upgrade`, from `overview.Upgrades`.
The fix hint of the view and the "What to do" list of the markdown report read it.
_Avoid_: fix target, bump

**Agent block**:
The closed "For AI agents" YAML block of the pull request comment. It holds the gate, each shown
finding group with its fix as data, the finding ids and the command that downloads the report
artifact. `vet-agent: v1` is its version. `internal/plugins/sinks/prcomment/agent.go`.
_Avoid_: machine block, bot data

**Report artifact**:
The workflow artifact that holds the JSON report of a run of the GitHub Action, `vet-report` by
default. The `report-artifact` input names it.
_Avoid_: report upload

**State block**:
The hidden block at the end of the pull request comment. It holds the head commit and the finding ids
of the last run, so the next run can say what a push resolved. It never changes the gate. A block
that does not parse gives no progress line.
_Avoid_: comment state, metadata

**Comment proxy**:
The SafeDep service that posts the pull request comment of a fork run of a public repository, because
the token of a fork run cannot write. `ghcp`, in `internal/plugins/cloud/ghcp`.
_Avoid_: comment bot, relay

**GitHub Action**:
`action.yml` and the `action/` scripts of this repository. `install.sh` picks, checks and installs a
vet release. `scan.sh` runs `vet scan` and maps the report to the outputs. Each rule of the gate, the
comment and the state is in Go. `vet ci init` writes the workflow that uses it.
_Avoid_: vet-action (the v1 action)

**Workload identity**:
The identity that a CI platform signs for a job, such as the OIDC ID token of a GitHub Actions job
with the permission `id-token: write`. When `SAFEDEP_TENANT_ID` is set and `SAFEDEP_API_KEY` is not,
vet exchanges it with SafeDep Cloud for a short-lived **workload credential**, and revokes the
credential when the run ends. The workload credential has no fixed API key: it refreshes itself and
goes on each gRPC call. A failed exchange is the `workload_exchange_failed` diagnostic, and the scan
makes no call to SafeDep Cloud. The inventory sync names the endpoint `gh:` and the repository,
because SafeDep Cloud accepts no other endpoint for the credential. `dry/cloud` owns the exchange. `credentials.Result.Workload` in
`internal/credentials` and `grpcdial.Cloud` use it.
_Avoid_: OIDC login, keyless API key

**Release channel**:
The set of releases that the action takes with `version: auto`: `prerelease` or `stable`.
`action/channel.json` on the default branch selects it. It never shortens the release cooldown.
_Avoid_: track, ring

**Release cooldown**:
The age that a release needs before the action or `vet ci update` takes it. The age counts from the
latest of the publish time, the asset update times and, in the action, the attestation time.
`github.Choice` and `action/resolve.jq`. The action input `release-cooldown` sets it, in hours. It is
not the dependency cooldown.

**Dependency cooldown**:
The age that a package version needs before the `dependency-cooldown` control stops reporting it:
2 days by default, the same as pmg. `plugins.dependency-cooldown.options.days`, `--cooldown-days`
and the action input `package-cooldown` set it, in days. The `skip` option lists the packages that
the control does not check. The control reports a `high` finding, and a policy rule decides the
gate. It is not the release cooldown.

## State and configuration

**State directory**:
The directory of the scan index and the scan files. The **scan index** (`vet.db`, `state.Index`)
holds one row for each scan. The **scan file** (`scans/<id>.db`, `state.Scan`) holds one scan as it
runs, and implements `plugin.State` and `plugin.Report`. `state.Store` is the handle for both.
**Retention** deletes old scans, and never the last completed scan of a target. A scan file
records its **format**. vet refuses a scan file of another format and does not migrate it.
_Avoid_: database, history

**Saved scan**:
A completed scan that `vet report` commands read by id, by `last`, or from a scan file or a `json` or
`jsonl` report file. `reportdoc.Doc` holds one in memory.
_Avoid_: saved report (when you mean the scan)

**Config layer**:
One origin of a config value: `default`, `preset`, `managed`, `file`, `env` or `flag`, from lowest to
highest. `config.Layer`. Only one file layer applies.

**Preset**:
A built-in set of config keys that `--preset NAME` applies as the `preset` config layer, as `cbom` for
`vet scan` and `inventory` for `vet endpoint audit`. `config.Preset`, listed by `config.Presets`.
`Preset.Kinds` names the scan kinds that take it, and `config.PresetFor` refuses a preset of another
kind. Each higher layer can change a key of the preset.
_Avoid_: profile (a crypto profile or the SafeDep credential profile)

**Option source**:
The config layer that set a plugin option, with the file base name, the variable or the flag, as
`file config.yml` or `flag --cooldown-days`. `config.Origin.Short`. A control asks for it through
`plugin.Originer`, so a finding can say where a setting came from. The vet default has no source.
_Avoid_: origin (the origin of a package: declared or installed)

**Managed config**:
A config file that an administrator puts in the managed directory. It applies only when root owns it.
**Lockdown** (`managed.lockdown: true`) locks each key that the managed file sets: an env var for a
locked key is ignored, and a flag for it exits 2.

**Plugin options**:
The config section of one plugin: `plugins.<name>.enabled` and `plugins.<name>.options`.
`plugin.Config` decodes the options and rejects an unknown key. `internal/plugins/builtin` is the one
list of built-in plugins with a config section. It holds the description of each plugin and its
**switch**: whether `plugins.<name>.enabled` turns it on and off, and its state with no key.
`config.Plugin` is that view of a plugin. A report format has no switch, because `-o` and `--report`
select it. A key that names no built-in plugin, or the enabled key of a report format, is an unknown
key.

**Ephemeral**:
A run with no saved state: `--ephemeral` or `VET_EPHEMERAL`. vet also falls back to it when the
default state directory is not writable.

**Keychain profile**:
The SafeDep credentials of one credential profile: the API key, its tenant and the token. Every
SafeDep tool shares them. `dry/cloud` keeps them under the service `safedep`, with the profile
in each key, as `default/api_key`. The **key storage**, `cloud.key_storage` in the user cloud file,
says where: `keychain` (the OS keychain, the default) or `file` (the shared plaintext key file,
`safedep/creds.json` in the user state directory). `cloud.insecure_keychain_fallback`
lets vet use the plaintext key file only with the key storage `keychain` and no OS keychain.
`cloud.keychain_file` replaces both, for tests. A key file that vet cannot read with the key storage
`file` is the error `credentials_key_file_invalid`. `internal/credentials`.
_Avoid_: credential store, keyring, login file

**User cloud file**:
The file that the SafeDep tools of one user share: `safedep/cloud.yml` in the user config directory
(`~/.config` on Linux, `~/Library/Application Support` on macOS, `%APPDATA%` on Windows). vet reads
its `cloud.key_storage`. Through dry, it also reads `cloud.endpoint_id`, `cloud.tenant` and the
cloud gate keys. vet never writes it. `cloud.UserCloudFilePath`
in dry gives the path. A file that vet cannot read, or an unknown `key_storage`, is the error
`credentials_user_cloud_file_invalid`, which names the path and quotes no line of the file.
`cloud.keychain_file` skips it.
_Avoid_: cloud config, CLI config

**SafeDep cloud config**:
The `cloud.yml` that every SafeDep tool reads through `dry/cloud/managed`. It is the **shared managed
file** that IT installs (`/etc/safedep/cloud.yml` on Linux) if one exists, and the user cloud file
otherwise. It is not the vet managed config. `credentials.Link` loads it once for each run. Its
`cloud.tenant` takes priority over the login. `Link.Target` returns the tenant and the API address
that dry picks. A different tenant in the file is a tenant mismatch.

**Managed mode**:
dry loaded a valid shared managed file. vet then sends all authenticated calls to one address:
`cloud.endpoint_url` from the file, or `api.safedep.io:443` if it is not set. This covers the
workload identity exchange (`Link.Resolve`), package lookups and the inventory sync (`Link.APIURL`),
and the tenant policy. vet ignores `cloud.endpoints.api`, `VET_CLOUD_ENDPOINTS_API` and
`SAFEDEP_CLOUD_DATA_ADDR`, so a run uses one host and one credential. Runs without credentials still
send package lookups to `cloud.endpoints.community`. dry rejects a file whose `cloud.endpoint_url` is
not an `https` URL. vet then uses the user settings, and the inventory sync warns and stays off. If
the URL has no host, the run stops with `credentials_endpoint_url_invalid`. `runner.Cloud` holds the
link, the credentials and the API URL of a run. Only `runner.OpenCloud` reads `cloud.endpoints.api`
(`TestOnlyTheCloudOfARunReadsTheAPIURL`). Without managed mode, the settings work as before.

**Cloud gate**:
Whether the SafeDep cloud config lets vet send the data of one use case to SafeDep Cloud. The value is
on, off or no config. `cloud.enabled`, `tools.vet.cloud` and `use_cases.<id>.enabled` can turn it
off. With no config, the vet config decides. Only the inventory sync uses it today.
`credentials.Link.Gate`, which wraps `managed.Snapshot.Gate`.
_Avoid_: cloud switch, kill switch

## Endpoint

**Endpoint**:
The machine that `vet endpoint audit` checks: a developer machine or a CI runner. Its target key is
`endpoint:<hostname>`. The endpoint source reads its AI tools, MCP servers, agent skills, editor
plugins, IDE extensions, machine package folders and agent config files. A `cloud.endpoints.*` key or a
`vet doctor` `endpoint.*` check names a SafeDep service URL, not an endpoint.
_Avoid_: host, device, agent

**Endpoint id**:
The name of an endpoint in SafeDep Cloud. Every SafeDep tool on one endpoint sends the same id, so
SafeDep Cloud shows one machine as one endpoint. `endpointsync.ResolveEndpointID` in dry takes the
first of: `plugins.cloud-inventory.options.endpoint_id`, `SAFEDEP_ENDPOINT_ID`, the id of a hosted CI
runner (`gh:<repository>`) or of a Kubernetes workload (`k8s:...`), and the host name with the
machine id. `environment.Detect` finds the CI runner and the Pod once for each run. Under a workload
credential, the inventory sync uses `gh:<repository>`. `internal/plugins/cloud/inventory`.
_Avoid_: machine name, device id

**Inventory item**:
A tool on an endpoint that is not a package of a manifest: `ai-tool`, `mcp-server`, `skill` or
`editor-plugin`. `report.InventoryItem` and `report.InventoryKind`. `inventory.Item` in
`internal/endpoint/inventory` is the one detailed form that every endpoint scanner builds. The
endpoint source maps it to the report record, and keeps its finer kind as the `report.InventoryType`,
its keys (`inventory.ItemIdentity`, `inventory.SourceID`), the user of its home directory and the
data of its type. An IDE extension that a marketplace serves is also a package of an `endpoint`
manifest, so the controls check it.
_Avoid_: asset, tool (as a type name), AI tool (as a type; the report kind is `ai-tool`)

**Inventory sync**:
The `cloud-inventory` plugin sends the inventory items of an audit to SafeDep Cloud as
`VetInventoryEvent` messages, with the `dry/cloud/endpointsync` client. It runs when the run has
credentials and the cloud gate is not off. The client keeps the events in an
`inventory-sync-<key>.db` log in the state directory until SafeDep Cloud confirms them. Each API URL and tenant has its own log, so a switch of the tenant
does not send the events of one tenant to another. Under a workload credential, each endpoint also has
its own log. `internal/plugins/cloud/inventory`.

**Package sighting**:
An inventory event of the kind `PACKAGE` that the inventory sync sends for one package version of an
audit: the version, its locations and the audit scope user, with the reason `new`, `changed` or
`baseline`. A **location** is one manifest or package folder that holds the version. Control Tower
records the sighting as a component sighting. vet sends no sighting for a version that left the
machine. An IDE extension stays an inventory item. `versions` and `plan` in
`internal/plugins/cloud/inventory`.
_Avoid_: package event, observation

**Audit scope user**:
The OS account that runs `vet endpoint audit`: the user, `_safedep` for the machine-wide audit of the
SafeDep daemon, or root with `--all-users`. vet looks it up by the uid of the process, and uses
`uid:<n>` when the lookup finds no account. Each audit scope user has its own rows in the sent set.

**Sent set**:
Each package version that the inventory sync wrote to its log for one endpoint and audit scope user,
with the digest of its locations and the time of the write. vet marks a version at the write to the
log, not when SafeDep Cloud confirms it. The key is the identity on the wire (ecosystem, raw name and
raw version), not `model.PackageKey`, so a new identity rule keeps the rows. A row goes after 35 days
with no send. When SafeDep Cloud refuses the sync because of the plan, vet deletes all rows of the
endpoint, because the client also deletes the events that wait in the log. `inventory-sent-<key>.db` beside the log. `state.SentSet`.

**Secret word**:
A word in the name of a flag, a variable, a header or a URL query key of an MCP server that marks
its value as a secret. vet removes such a value before the inventory item goes into the report or
to SafeDep Cloud. The built-in words are in `builtinSecretWords`, and `endpoint.secret_words` adds
more. `Registry.Discover` in `internal/endpoint/aitool` removes the secrets of each MCP server, so a
discoverer does not. The agent configuration controls remove the secrets of a finding snippet with
their own rules (`redact` in `internal/plugins/controls/agentconfig`).
_Avoid_: secret key, redact key, sensitive key

**Install evidence**:
What shows that a coding agent is on an endpoint, other than its config. A config file can stay
after a user removes the agent. The values are `config`, `binary` (a confirmed CLI on `PATH`),
`extension` (an IDE extension of the agent) and `app_bundle` (a documented install location). The
inventory item of the agent holds them in `agent.evidence`, and `agent.installed` is `true` when
they hold more than `config`. `installEvidence` in `internal/endpoint/aitool` sets both after every
discoverer has run.

**Agent config**:
A file that tells an AI agent or an editor to run commands or connect to servers: editor tasks, agent
settings and hooks, devcontainer files, git hooks, MCP configs and agent instruction files.
`internal/plugins/internal/agentfiles` classifies them, and the `agent-config` control checks them.
`agentfiles.HomeFiles` is the one list of the files that a home directory can hold. `agentfiles.MCP`
is the one table of the MCP config files of each coding agent, with the format (JSON, TOML or YAML)
and the keys that hold the servers. A test fails when an agent spec of the endpoint discovery reads
an MCP file that the table does not hold.

**Hidden code**:
Code that a file hides from a person who reads it: code after a long run of spaces in a build config,
a script in a file with the name of a font or an image, a payload in invisible Unicode characters, or
a script that rewrites the git history. A text asset (`.svg`, `.css`, `.map`) hides a script when it
does not start as its format. A font payload is encoded data or script text in a binary font. A
split payload puts its invisible characters in many files, each under the limit of one file. Dynamic
code is a build config or an npm entry script that runs code that a reader cannot see, such as
`eval` or `require` of a computed name. It needs a vet built with CGO, and a build without CGO
skips it. `internal/plugins/internal/hiddencode` classifies the files
(`hiddencode.Class`) and finds each sign (`hiddencode.Signal`). The `code/hidden` extractor and the
`hidden-code` control share it. `campaigns.yaml` holds the markers that name a known campaign, such as
PolinRider, in a finding.
_Avoid_: obfuscation (a payload can be plain code), steganography

**Build-time code**:
Code of the project that runs when a developer or a CI job builds, tests or installs it. It is a build
config, a file of the project that a build config loads with a plain path or names in a jest setup key,
or a file that an npm lifecycle script or the test script runs. The dynamic-code check reads each file
of them that node runs as JavaScript. In a file that a config loads or that a script runs, it reports only eval,
Function, vm, and require on the global object or under another name. A loader needs one of these to
run code that it decodes. A lifecycle script is a script that npm runs on its own, such as `pretest`,
`postinstall`, or the `pre` or `post` script of another script. `hiddencode.Hooks` is the class of a
`package.json`, which vet reads for its scripts and its jest key. A **route** is the link from a config
or a `package.json` to a file that it loads or runs (`routes.go`). A sign in a routed file has
`Signal.Path`.
_Avoid_: entry point (the call graph term)

**npm entry script**:
A script of a global npm install that runs at each npm or npx command, such as `npm/lib/cli.js`.
`hiddencode.Entry` and `hiddencode.EntryFiles`. `vet endpoint audit` checks the entry scripts of the
global folders of the user, and of the machine with `--all-users`.

**Machine package folder**:
A folder of installed packages that `vet endpoint audit` reads on each run: a global npm folder,
the user site-packages of pip, a pipx venv, a uv tool, a folder of Go or Rust binaries, or a gem
folder of a user. With `--all-users`, also the machine-wide npm, pip and gem folders. A folder is
one `endpoint` manifest with its path, and each binary of a folder of binaries is one with the path
of the binary. The extractor names the kind, as `endpoint/pip-user`. `endpoint.machine_packages:
false` turns their packages off.
`internal/plugins/sources/endpoint/roots.go` is the one list of the folders of each OS. vet finds
a global npm folder also from the `node` and `npm` commands on `PATH` and from the npm prefix, and
runs no command. `packageRoot` in the code.
_Avoid_: global packages (when you mean more than npm), system packages

**Fence**:
The folder that `vet endpoint audit --all-users` keeps each read of a file in. vet runs as root and
reads the home of each user, so a link of a user could make root read a file of another user. The
fence of a home keeps each read of a file of another user in that home. The fence of a machine-wide
npm folder keeps each read of the folder in it. A link that stays in the fence works, and a link out
of it gives nothing. A machine-wide npm folder that only root can change has no fence. The files of
the user that runs vet have no fence and follow each link.
`fencedFS` in `internal/plugins/sources/endpoint/fence.go` reads a fence through `os.Root`, and
`endpointFS` sends each file of the artifact through the fence that holds it. `packageRoot.fence`
names the fence of a machine package folder. The inventory scanners read the home of another user
through `inventory.Files`, which `inventory.FilesIn` points at the fence of the home.
_Avoid_: sandbox, jail

**Project folder**:
A folder that `vet endpoint audit --projects` walks for the repositories of a machine. The audit reads
the agent and editor configs, build configs, assets and scripts of each one, and follows a linked
config folder. `agentfiles.ConfigDirs` names the config folders. With `--packages`, the walk also
adds the files of the package extractors of the selection, with a cap of its own, and reads no
package file in a package cache. With the installed packages, the walk also reads the `package.json`
of a linked package folder in `node_modules`, such as an npm workspace, at its install path. The Go module cache that `GOMODCACHE` or `GOPATH` names is a package
cache too.

**Control-only file**:
A file that a source names for the controls only, such as a `package.json` in a package cache or any
file of a `--projects` folder with no package selection. The engine runs on it only the extractors
whose controls read the file itself (`scalibr.ReadsFileOnly`), so it gives no package.
`plugin.Artifact.ControlOnly` lists these files of `Artifact.Include`.

## Model files

**Model file**:
A file of the target that a model loader or runtime reads: weights in the GGUF, safetensors, torch,
pickle, joblib or NumPy format, a chat template or a tokenizer config. The `model/file` extractor in
`internal/plugins/extractors/modelfile` gives a `model` manifest for each one, by its name or, for a
renamed GGUF file or pickle, by its first bytes. The extractor is a `scalibr.Sniffer`, so pull request
mode reads these first bytes before it copies or hashes a file. It skips a **Git LFS pointer**, the
text file that Git LFS commits in place of a large file, when the name of the pointer claims a model
format. vet checks no model bytes for it. The skip is a `scalibr.Skipped`, and the engine counts the
pointers in one `model_lfs_pointer` warning.
_Avoid_: model (the `model` package of vet), weights (one kind of part)

**Model artifact**:
One model that the model checks read, as the parts of its files. `artifact.Artifact` in
`internal/plugins/internal/modelfile/artifact`. A local model artifact is one model file of the
target. A file that vet cannot read lists in `Artifact.Unread`, and the scan of the artifact is then
partly checked, never clean.
_Avoid_: artifact alone (a source artifact), model (the `model` package of vet)

**Part**:
One typed piece of a model artifact: the weights, a chat template, a tokenizer config or a container.
`artifact.Part` has a kind, the format of its content, the format that its name claims (`Named`), a
dialect and an origin. The dialect is the template language of a chat template, or the record framing
of the storages and tensors members of a legacy torch tar. The origin is the path of the file and the place in it (`Element`),
such as a GGUF key, a JSON pointer or a zip member. `Part.Ref` names it as `path#element`. The content
decides the format: one real `.pt` file was ONNX. A part reads its bytes on demand, and each read
charges the **read budget** (`artifact.Budget`) of the artifact. A read past the budget gives an
`artifact.BudgetError`. The budget also caps the bytes that the views decode and hold for the
artifact, such as the inflated members of a zip, at `artifact.MaxDecoded`.

**Split**:
The step that gives the parts that a part holds, such as the chat template in the GGUF metadata or the
pickle members of a torch zip. `split.Splitter` and `split.Expand`. A child part is a byte range of
its parent when it can be. Its offset (`artifact.Origin.Offset`) counts from the start of the root file,
at any depth, so a finding names the byte that a reader of the file finds.

**Model view**:
A parsed form of a part, such as the GGUF header or the pickle call stream. `view.View` in
`internal/plugins/internal/modelfile/view`, with one sub-package for each view. A `view.Session`
builds each view of a part once and shares it with the split step and every model check. A view
parses bytes and never runs them.
_Avoid_: view alone (the stderr view of `internal/view`)

**Model control**:
The control plugin `model` in `internal/plugins/controls/model`. It runs the model checks on the file of
a `model` manifest and gives one control id for each model check, and `model-partly-checked` for a
file that vet checked only in part. It maps the grade of a signal to the severity and the proof to the
confidence. The finding has a file subject. The part and the key of the signal go in the discriminator
and in the evidence, so each part of a file gets its own finding id. It shows the visible text in
ASCII with URLs defanged, as `hxxps[:]//x[.]example`. In pull request mode it reports only the signals
that the base version of the file did not have, or had at a lower severity. Each model control warns until a false-positive run
makes it an attack control.

**Model check**:
A function that reads the views of the parts of a model artifact and returns signals. `check.Check`
in `internal/plugins/internal/modelfile/check`. Each model check feeds one control id of the `model`
control. A model check sets no severity, no attack flag and no gate. `checks.All` lists them.
`scan.Run` in `internal/plugins/internal/modelfile/scan` splits the parts of an artifact and runs the
checks on them.
_Avoid_: check alone (a doctor check), rule, detector

**Model signal**:
One piece of evidence of a model check: the origin of the part (`artifact.Origin`, named as
`path#element` by `Signal.Ref`), the place (`check.At`: offset, line and key), a title,
the visible text, a grade and a proof. `check.Signal`. The **grade** (`check.Grade`) says what the
signal shows: `runs-code`, `evasive` or `unknown`. The **proof** (`check.Proof`) says how the check
knows it: `structural`, `heuristic` or `metadata`. The `model` control maps the check and the grade to
a severity, and the proof to a confidence. [controls.md](controls.md#model-files) holds the table.
_Avoid_: signal alone (a hidden-code signal), verdict

**Chat template**:
The template that the runtime of a model renders on each prompt. The user does not see the result.
`tmpl.Template` in `internal/plugins/internal/modelfile/view/tmpl` is one AST for the Jinja and the Go
template dialects. A **template fragment** (`tmpl.Fragment`) is fixed text that can reach the prompt,
with the conditions around it. vet parses a template and never renders it.
_Avoid_: prompt template, prompt format

**Format error**:
A part whose bytes break the rules of its format, or hold a field over a reference limit of vet
(`Limit`). `view.FormatError`. The `malformed-model-file` check reports it. A budget error is not a
format error: it leaves the file partly checked.

**Pickle globals**:
The lists that grade the globals of a pickle stream, in
`internal/plugins/internal/modelfile/checks/pickle_globals.go`: the exact allowlist, the framework
class prefixes, the strong set that runs code, the denylist of picklescan, and the globals that the
check grades by each call. `pickleGlobalsVersion` changes with each list, and the `unsafe-pickle`
check folds it into its version, and `pickleGlobalsHashes` pins each version to a hash of the lists.
The allowlist matches only an exact module and name, never a prefix. Only the framework classes match
by a module prefix (`pickleFrameworks`), and only for a name of one segment in CapWords, such as
`torch.nn.modules.linear.Linear`. A function of a framework module does not match.
_Avoid_: safe list, denylist alone

**Zip differential**:
A place where two zip readers see different files: the central directory and a local header give a
different name, method or flag, a CRC does not match, two members have one name, or bytes come
before the archive. `container.Anomaly`. The `evasive-model-archive` check reports each one.

## Crypto

**Crypto asset**:
One algorithm with its parameter, hash, mode, padding and operation, with each call as a **crypto
occurrence**. `report.CryptoAsset` and `report.CryptoOccurrence`. A crypto capability holds its
crypto assets. `CryptoAsset.Key()` tells two assets of one capability apart. A scan with a crypto
profile gives each asset a crypto status, a crypto rule and a fix.
_Avoid_: crypto finding (a finding is the output of a control)

**Crypto block**:
The `crypto` key of a signature entry: the algorithm, the operation, and the arguments that give the
key size, the curve or the hash of a call. `cryptoBlock` in the `codeusage` enricher. A block at the
signature level is the default of each condition, and a block of a condition overrides its fields.
The call graph schema has no such key, so the enricher takes it out before it decodes the entry.

**Hash descriptor**:
A call that makes a hash object for another crypto call, as pyca `hashes.SHA1()` or Bouncy Castle
`new SHA1Digest()`. The condition has `descriptor: true` in its crypto block. When a call with a
crypto asset takes it as an argument, `markOuterCalls` and `carryHashes` in the `codeusage` enricher
give its hash to that asset, and the descriptor gives no asset of its own.

**Marker signature**:
A crypto signature with the tag `marker-only`, as `crypto.ca-marker` of `markers.yaml`. Its `ca`
block marks the function of a call that makes a CA certificate, so a key that the same function makes
is a root key. `markRoots` in the `codeusage` enricher reads it. Its matches give no capability.

**Profile-only signature**:
A crypto signature with the tag `profile-only`, as the signatures of `byname.yaml`. Its matches count
only when the scan has a crypto profile. `visibleMatches` in the `codeusage` enricher drops them from
a scan with no profile, so these signatures do not change a default scan.

**Crypto use**:
One use of crypto that vet judges: an algorithm with its parameter, hash, mode, padding, operation
and root mark. `rules.Use` is the input of `Profile.Judge`.
_Avoid_: crypto call (a call is one occurrence of a use)

**Crypto rule**:
One row of the rule table in `internal/crypto/rules`: a match on a crypto use, a crypto status, a
reason, a fix, the dates and the primary source. A row of the NSA advisory also has a quote and a
page.
_Avoid_: rule alone (a rule is a policy rule)

**Crypto profile**:
A named set of crypto rules, as `nist-ir-8547` or `nsa-2026-12`. `rules.Profile`. A profile holds
the rules of its base, so it never gives a less severe crypto status than its base.
_Avoid_: profile alone (the SafeDep credential profile of `--profile`)

**Crypto use check**:
One check that tells a crypto call that is not a security use, as a call in a test file or a hash
that builds a cache key. `use.Check` in `internal/crypto/use`. `use.Of` runs the checks. A check only
lowers the severity of a crypto finding to `info`.
_Avoid_: check alone, context check

**Crypto status**:
The judgement of a crypto use under a crypto profile: `broken`, `not-approved`,
`quantum-vulnerable`, `acceptable` or `unknown`. `finding.CryptoStatus` in a report and a finding.
`rules.Status` holds the same values, and `TestStatusesAgree` keeps the two lists equal.

## Tests

**Golden file**:
A file that holds the expected output of a test. `internal/golden` compares it. `make golden`
rewrites the golden files and the report schemas.

**Acceptance catalog**:
The list of user-facing guarantees in `test/acceptance/catalog.yaml`. Each row has a feature id (the
script path), a tier (`P0` an incident if it breaks, `P1` important, `P2` tracked) and labels. A
`testscript` script under `test/acceptance/scripts/` checks the guarantee. A script with no row fails
`TestCatalogIntegrity`.

**Evasion corpus**:
The synthetic cases in `test/evasion/cases/` that copy the shape of an attack and the shapes that an
attacker can change. `TestEvasionCorpus` scans each case and writes `test/evasion/coverage.md`. A
**known miss** is a case with a `miss` line: the detections do not catch it yet. Its `have` line
holds what the scan gives today. A **near miss** is a clean case that looks like an attack and must
give no finding.

**False-positive run**:
The scan of the clean projects that `test/falsepositive/repos.yaml` pins at fixed commits. It fails on
each attack finding. A new detection with a risk of false positives warns until a clean run makes it
an attack control. The workflow `false-positive.yml` runs it, because it needs the network. Its
**crypto run** scans the projects of `test/falsepositive/crypto.yaml` with each crypto profile and
fails on a crypto finding above `low`.

**Crypto corpus**:
The 31 repositories that `test/callargs/pins.txt` of `safedep/code` pins, and the harness
`test/cryptocorpus` that scans them. It measures the parameters on the labelled slots of
`sites.json`, the facts and the crypto status on the **hand labels** of `test/cryptocorpus/labels.yaml`,
the share of unknown parameters, the scan time, and the default scan against `origin/v2`. A fixed
rule picks the sites of the hand labels, and a person writes their facts from the code.
_Avoid_: benchmark (the numbers are exit criteria)

**Conformance check**:
A test in `plugin/plugintest` that a plugin of each kind must pass, such as `TestControl` or
`TestSink`. `plugintest.MemState` and `plugintest.SampleReport` are the in-memory scan and the sample
report for these tests.

## Overloaded words

Some words name more than one thing in the code. Qualify them.

| Word | Meanings | Write |
| --- | --- | --- |
| artifact | the input that a source yields (`plugin.Artifact`); a model and its parts (`artifact.Artifact`) | artifact; model artifact |
| base | the base ref of pull request mode; the older scan of `vet report diff` | base ref; base scan |
| broken | a policy rule that errors at evaluation; the crypto status `broken` | broken rule; crypto status `broken` |
| cache | the enrichment cache; the base extraction cache; the `cache` config section | enrichment cache; base cache |
| cause | a finding group, as the pull request comment counts it; the reach cause of a vulnerability finding | cause in the comment and its docs; finding group in code; reach cause |
| check | a `vet doctor` check; `plugin.Checker`; an OpenSSF Scorecard check; a model check (`check.Check`) | doctor check; Scorecard check; model check. Never for a control |
| cooldown | the dependency cooldown of the `dependency-cooldown` control; the release cooldown of the action | dependency cooldown; release cooldown |
| endpoint | the machine; a SafeDep service URL | endpoint; service URL |
| key | package key; finding key; target key | the full term |
| kind | scan, artifact, manifest, record, subject, inventory, capability, occurrence, plugin and part kinds; the label of a finding in a markdown report (`render.Kind`) | the full term |
| mode | scan mode (`full`, `delta`); messaging mode (`--mode`) | scan mode or pull request mode; messaging mode |
| report | the report stream; `plugin.Report`; a report format; the `cloud` report sink | the full term |
| root | the roots of a dependency graph; `Artifact.Root`; an application root | graph root; target root; application root |
| profile | the SafeDep credential profile of `--profile`; a crypto profile | credential profile; crypto profile |
| rule | a policy rule; a workflow control rule; the identity rule of an ecosystem; a crypto rule | policy rule; identity rule; crypto rule |
| signal | a sign of hidden code (`hiddencode.Signal`); the evidence of a model check (`check.Signal`) | hidden-code signal; model signal |
| source | a source plugin; a policy source; an evidence source | the full term |
| store | `state.Store`; the `policy.Store` interface | state store |
| view | the stderr view of a scan (`internal/view`); a parsed form of a part of a model (`view.View`) | stderr view; model view |
