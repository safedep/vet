# vet scan

Scan a project, a repository, an image, an SBOM or a package.

## Synopsis

```text
vet scan [TARGET] [--base-ref REF] [--fail-on SEVERITY|attacks] [--policy FILE|NAME]
         [--report FORMAT=PATH]... [--strict] [--resume | --fresh] [--no-cache]
         [--exclude GLOB]... [--packages declared|installed|all] [--cooldown-days N]
         [--reach off|import|function] [--entrypoint PATH:FUNCTION]... [--entrypoints-only]
         [--preset cbom]
         [--state-dir DIR] [--cache-dir DIR] [--ephemeral]
         [-o table|plain|json|jsonl|sarif|markdown|cyclonedx|gitlab|bitbucket]
```

## Description

`vet scan` finds supply chain risk in a target. The target is one of these:

| Target | Example |
| --- | --- |
| A directory. The default is the current directory. | `vet scan`, `vet scan ./app` |
| A git repository URL. vet makes a shallow clone. | `vet scan https://github.com/safedep/vet` |
| A container image, from a registry or a `.tar` file. | `vet scan oci://alpine:3.20`, `vet scan image.tar` |
| An SBOM file, CycloneDX or SPDX. | `vet scan bom.cdx.json` |
| A package URL. | `vet scan pkg:npm/left-pad@1.3.0` |

vet extracts the packages and the GitHub Actions workflows, checks the packages with SafeDep
Insights and SafeDep Threat Intel, and runs the controls: malware, known vulnerabilities, the dependency
cooldown, lockfile poisoning, dangerous workflow triggers, template injection and unpinned actions.
vet works with no credentials. `vet auth login` uses the API of your tenant.
SafeDep Insights and SafeDep Threat Intel have no data about Hugging Face models (`pkg:huggingface/...`)
yet. vet does not send the name of a model to them today, and each of the two enrichers records an
`enrich_not_sent` warning. A later version of vet can send the name when SafeDep checks models.

A plain scan reports and exits 0. `--fail-on` and `--policy` set a gate. The gate fails, and vet
exits 1, when an unsuppressed finding is at the severity or above, or matches a fail rule of the
policy. The `policy.fail_on` and `policy.file` config keys set the same gate for every run. A
policy NAME with no extension and no directory is `policies/NAME.yml` in the vet config directory,
as `vet policy init` writes it, unless the current directory has a file with that name.

`--base-ref` compares the target with a git ref, for example `origin/main`. vet then checks only the
packages and the workflows that the change adds or modifies, and reports only their findings. When vet
trusts the GitHub Actions lockfile, a workflow is also modified when the change removes one of its
lockfile entries. When
vet reads each base file, it keeps the extraction of the base commit in the state directory. The
next scan with the same base commit reads it and does not extract the base again. The table counts the changed packages. It
shows a CHANGE column only when the rows have different changes. A `--base-ref` that git does not
know exits with code 2 and leaves no scan in the index.

stdout gets the report in the `-o` format. With no `-o`, the format follows the mode: `table` in a
terminal, `plain` in CI and `json` under an agent. stderr gets the progress, the diagnostics and the
gate line. In a terminal, vet first prints its banner. A live line then shows the folder that vet
reads, and the run time of the code index and of the call graph search against their budget. With no
terminal, vet prints the progress of a stage every 15 seconds once the stage runs that long. vet
shows the first five diagnostics: errors first, then a code analysis that stopped at its budget.
`-v` and the agent mode show all of them, and `vet report show SCAN_ID -v` lists them again.
The log lines of the parser libraries print only with `-v`. `--report FORMAT=PATH` also writes the report to a file. vet writes a temporary file and
renames it into place, so a failed write leaves no partial file.

`--packages` selects where vet finds packages. The `scan.packages` config key sets it for every run.

| Value | vet reads |
| --- | --- |
| `declared` | The lockfiles and the manifests. The default for a directory and a git URL. |
| `installed` | The packages on disk: `node_modules`, Python `site-packages` and `dist-packages`, Go binaries, installed gems and Rust binaries built with cargo-auditable. |
| `all` | Both. The default for an image. |

Use `installed` for a deployed app, a build output, an unpacked archive or a mounted file system. A
declared scan does not walk `node_modules`. No declared extractor reads a file under `node_modules`,
`site-packages` or `dist-packages`, because those files belong to installed packages.
Each installed package is in a manifest of kind `installed`, with the path of its metadata file. vet
does not report the project itself as an installed package: the `package.json` of the project, an
editable install or a wheel in `dist/`, the main module of a local Go build and the root crate of a
Rust binary.
Each selection reads the GitHub Actions workflows and the agent config files.
`--base-ref` reads declared packages only, because git does not hold installed packages.
When a default scan of a directory skips `node_modules`, `site-packages` or `dist-packages`, vet
names the directory and the flag that reads it. With `all`, the `installed-not-locked` control
reports a package in `node_modules` that the npm lockfile of its project does not list.

A scan of a root file system does not enter `proc`, `sys`, `dev` and the macOS `System/Volumes`.
On Linux, vet also skips each pseudo file system, such as proc, sysfs and cgroup, wherever it is
mounted. A path that the user cannot read gives one diagnostic with a count.

vet reads the source files of a directory target and of a git clone. It records which packages the
code imports, and the AI and crypto capabilities that the code calls. The `cyclonedx` report writes
the capabilities as an xBOM and a CBOM. `cache.db` keeps the index of each file, so the next scan
parses only the files that changed. vet parses the code while it waits for SafeDep Insights.
`plugins.codeusage.options.budget` bounds the time, 5m by default. A file that the budget stops is
not in the report, and a diagnostic counts these files and tells how to give the analysis more time.
`plugins.codeusage.enabled: false` turns off all code analysis. The code analysis needs a vet build with CGO. A static build scans with no code
analysis.

`--preset NAME` applies a set of config keys as one layer. The layer sits above the defaults and
below the managed file, the config file, the environment and the flags, so each of them can change a
key of the preset. A key that the
managed file locks keeps the value of the managed file. An unknown preset, or a preset of another
command, exits with code 2 and names the presets. The preset of `vet scan` is `cbom`, a crypto
inventory. The preset `inventory` applies to `vet endpoint audit` only (see
[endpoint-audit.md](endpoint-audit.md)). `cbom` sets these keys:

| Key | Value |
| --- | --- |
| `plugins.crypto.options.profile` | `nist-ir-8547` |
| `plugins.insights.enabled` | `false` |
| `plugins.malysis.enabled` | `false` |
| `plugins.actionrefs.enabled` | `false` |
| `plugins.codeusage.options.reach` | `off` |
| `plugins.codeusage.options.symbols_update` | `false` |

With `--preset cbom`, vet calls no SafeDep service, unless a config file (the user file or the
managed file), the environment or a flag turns a lookup or the tenant policy on again. With
`plugins.tenant-policy.enabled: true` and a workload identity, vet exchanges the ID token of the job
for a workload credential. vet does not fetch the tenant policy from SafeDep Cloud yet, so it applies
the local policy only.
The vulnerability, license and malware controls then find nothing. Set `plugins.malysis.enabled: true` in the config file to keep the malware
check. After the diagnostics, stderr names the checks that the preset skipped, as `Preset cbom: vet
skipped the vulnerability, license, malware and action commit checks`. The report header names the preset in
`header.scan.preset`, and the table shows the crypto table in place of the crypto summary line.
A SARIF log of the preset has the code scanning category
`vet/preset-cbom-skipped-insights-malysis-actionrefs/`. The category names the checks that did not
run, so its upload does not close the alerts of a full scan or of a preset run that keeps a check. Two uploads with the same skipped checks share one category, and
the second one replaces the alerts of the first. See [output formats](../output.md).

vet asks SafeDep Insights for the vulnerabilities, licenses and popularity of each package, and
SafeDep Threat Intel for its malware analysis. `plugins.insights.enabled: false` and
`plugins.malysis.enabled: false` stop these calls. The controls that read the data then find nothing
in it: the vulnerability, license, hygiene and reputation controls without Insights, and the malware
control without Threat Intel. A scan with either one off says so: stderr warns, the gate line and
the table say which checks did not run, and the report lists the enrichers in `header.scan.skipped`.
With both off and no other part of the scan that calls SafeDep Cloud, vet makes no workload
identity exchange. With a policy rule that names a family of the skipped checks, as
`finding.family == "malware"`, vet warns that the rule matches nothing. A SARIF log of the scan
has its own code scanning category, as `vet/skipped-insights-malysis/`.

Each vulnerability finding gets a reach. It says how far the code of the project reaches the
vulnerable package.

| Reach | Meaning |
| --- | --- |
| `called` | A call path from an entry point of the project reaches a vulnerable function. The finding shows the path. |
| `not-called` | No call path reaches a vulnerable function, and vet can prove it. See below. |
| `imported` | A source file imports the package, or a package that the code imports depends on it. |
| `unused` | No source file imports the package, and no imported package depends on it. A tool that the project runs from a script with no import, as a build tool, is `unused` too. |
| `unknown` | vet cannot tell. The cause names why: `no-graph`, `dynamic-import`, `budget`, `unread-files` or `no-source-files`. |

vet never shows `unknown` as safe. A source file that vet could not read or parse makes the packages
of its language `unknown`. So does a project with no source file that vet parses in the language of
the package, such as a project of `.jsx` files. A package that only test files import is `imported`, with a
test-only mark. `--reach` sets the level, and `plugins.codeusage.options.reach` sets it for every
run. `import`, the default, stops at the imports. `function` also follows the calls to the
vulnerable functions of Go and Rust packages, and a finding with no record of its vulnerable
functions stays `imported` with the cause `no-symbol-data`. The function level is opt-in. It parses
the code of the dependencies, and it gives few `called` or `not-called` answers on real projects
yet. `off` turns off the reach only, and the AI and crypto capabilities stay on.

At the function level, vet links one call graph of the project and of the Go modules and Rust
crates that it finds on the disk: the `vendor` directory first, then the module cache or the cargo
registry. vet never downloads a dependency. The search starts at the entry points that vet finds:
the main functions, the framework handlers, the tests and the exported functions of a library.
`vet report root list` lists them. `--entrypoint cmd/app/main.go:main` adds an entry point, and
`plugins.codeusage.options.entrypoints` adds a list for every run. The flag values join the
config list. An entry point needs `--reach function`. At another level it exits with code 2.
`--entrypoints-only`, or `entrypoints_only: true`, starts the search from the named
entry points alone. An entry point that names no file or no function of the project exits with
code 2. The call graph search has its own time budget, the same as
`plugins.codeusage.options.budget`, after the code index.

A finding is `not-called` only when all of these are true: the reach corpus of the language
(`test/reach`) has no call that the search misses, the record of the advisory names every
vulnerable function, a maintainer verified the record, vet read the code of the package, vet found
an entry point, the project imports the package, no other dependency that the project imports
depends on the package, no local package (such as a Cargo path dependency) can call it, and no file
that imports the package has a dynamic call. In each other case the finding stays `imported`, and
its cause says why. vet reads the dependency graph only from a lockfile, because an SBOM can list
only some edges. A `go.mod` holds no dependency graph, so a Go finding with no call path stays
`imported` with the cause `no-graph`:

| Cause | Why vet cannot prove `not-called` |
| --- | --- |
| `no-graph` | The lockfile holds no dependency graph, so another dependency can depend on the package. |
| `no-entry-point` | vet found no entry point, so the search started from every exported function. |
| `no-dependency-source` | The code of the package is not in `vendor`, in the module cache or in the cargo registry. |
| `no-symbol-in-graph` | The code of the package does not define a vulnerable function of the record. |
| `broad-record` | The record does not name every vulnerable function. |
| `unreviewed-record` | No maintainer verified the record. |
| `unresolved-call` | A call on the path is a call that vet cannot resolve. |
| `dynamic-flag` | A call on the path is dynamic, as reflection. |
| `transitive` | Another dependency can call the package, through code that vet did not prove. |
| `budget` | The time budget stopped the search. |
| `analysis-failed` | The search failed. A diagnostic says why. |
| `unproven-language` | The reach corpus of the language still has a call that the search misses. Rust is such a language today. |
| `weak-path` | The path has a call that the graph only guesses, as a call by name or through an interface. The finding keeps the path as evidence. |
| `no-symbol-data` | vuln-symbols has no record of the vulnerable functions of the advisory. |

vet reads the vulnerable functions from the signed bundle of
[vuln-symbols](https://github.com/safedep/vuln-symbols). It keeps the bundle in the cache directory
and asks for a newer one at most once a day. `plugins.codeusage.options.symbols_update: false`
stops the update, `symbols_bundle` reads a local copy of the bundle files and `symbols_pin` keeps a
CI run on one bundle id. The report header names the bundle. A scan never fails because of the
bundle: a missing, stale, unreachable or rejected bundle is a warning. A lockfile, an SBOM, an
image or a PURL has no source code, so the scan computes no reach and its header says so.

A backend that does not answer does not fail the scan. The controls that need its data do not run,
and the report has a diagnostic. `--strict` turns a diagnostic into exit code 3. That includes the
warnings of the code analysis, as a stale symbol bundle or a dependency with no code on the disk.
It also includes the `enrich_not_sent` warnings, so `--strict` fails each scan that holds a Hugging
Face model. SafeDep did not check the model, and `--strict` fails on each gap in the checks.

`--report cloud` sends the report to SafeDep Cloud, and vet prints the URL of the scan in the app.
It needs credentials: the profile of `safedep auth login`, an API key of `vet auth login`, or a
workload credential in a GitHub Actions job. vet checks the run before the scan, and exits 2 with no
scan when SafeDep Cloud cannot take the report:

| Code | Cause |
| --- | --- |
| `usage_cloud_credentials` | The run has no credentials. A profile with the OAuth tokens of the user and no API key counts as no credentials. |
| `usage_cloud_project` | The target has no git origin of the form `https://host/owner/repo`, and `plugins.cloud.options.project` is not set. A GitLab subgroup needs the option. A workload credential needs neither. |
| `usage_cloud_off` | The SafeDep cloud config turns vet off. The message names the file and the key. |
| `usage_cloud_tenant` | The SafeDep cloud config names another tenant than the login. |
| `usage_cloud_endpoint_audit` | `vet endpoint audit` has no cloud report yet, also with `--report cloud=PATH`. |

The options are under `plugins.cloud.options`, or in `VET_PLUGINS_CLOUD_OPTIONS_<OPTION>`:

| Option | Use |
| --- | --- |
| `project` | The name of the project in SafeDep Cloud. Without it, SafeDep Cloud names the project by the origin. |
| `version` | The project version. Without it, SafeDep Cloud takes the branch, the tag or the pull request of the scan. vet reads them on GitHub Actions. On another CI platform, a build with a detached HEAD has no branch, so set `VET_PLUGINS_CLOUD_OPTIONS_VERSION` there. |
| `required` | `true` makes a failed upload exit 3, also when the gate fails. Without it, a failed upload is a warning. |

vet tries each step of the upload 3 times when SafeDep Cloud does not answer, for at most 10
minutes. When the tries run out, the warning names the command that sends the saved scan again:
`vet report show SCAN_ID --report cloud`. SafeDep Cloud keeps one report for each scan id.

vet saves each scan in the state directory. `vet report show` renders it again with no new scan. A
scan that a signal stops saves its progress, and the next `vet scan` of the target continues it. A
newer scan of the target supersedes the stopped scan, and only `--resume` continues it.
`--fresh` starts a new scan. `--resume` continues a stopped scan of any age. `--ephemeral` keeps no
state and no cache after the scan.

## Examples

```text
vet scan
vet scan . --fail-on high
vet scan . --policy default
vet scan . --base-ref origin/main
vet scan . --base-ref origin/main --report sarif=vet.sarif
vet scan . --policy vet-policy.yml -o json
vet scan oci://alpine:3.20 --ephemeral
vet scan /srv/app --packages installed
vet scan . --preset cbom
vet scan pkg:npm/left-pad@1.3.0 -o jsonl
vet scan . --report cloud
```

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The scan completed, and the gate passed or no gate is set. |
| 1 | The gate failed. The report is complete and written. |
| 2 | A flag, the target, the config, the credentials or the policy is not valid, or `--report cloud` cannot send. No scan ran. |
| 3 | The scan or a report write failed, a required upload failed, or `--strict` found a diagnostic. |
| 130 | A signal stopped the scan. vet saved the progress, and the next `vet scan` continues it. |
