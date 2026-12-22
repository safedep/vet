# Output and saved scans

The terminal view goes to stderr. Report data goes to stdout with `-o`, and to files with
`--report FORMAT=PATH`. One scan writes many formats. A format that publishes the report itself,
such as a pull request comment, also takes `--report FORMAT` with no path. A failure to publish is a
warning, and the gate alone sets the exit code, unless the format makes the publish required.

```bash
vet scan -o json > vet.json
vet scan --report sarif=vet.sarif --report markdown=vet.md
```

| Format | Use |
| --- | --- |
| `table`, `plain` | People, and `grep` |
| `json`, `jsonl` | Programs. `vet report schema get` prints the JSON Schema |
| `sarif` | GitHub code scanning and other SARIF tools |
| `markdown` | A job summary, or a comment that you post with your own tools. It says what to do first: the upgrades of each manifest and the fix of each other cause. One table shows the findings that block, one table the findings to review, and a collapsed list the other findings of each control |
| `pr-comment` | One pull request comment that vet edits on each run, with the progress since the last run. `--report pr-comment` posts it in CI. `--report pr-comment=FILE` writes the body |
| `cyclonedx` | An SBOM with the findings as vulnerabilities, and the AI and crypto inventory (CycloneDX 1.7) |
| `gitlab` | A GitLab dependency scanning report, for `artifacts:reports:dependency_scanning` |
| `bitbucket` | A Bitbucket Code Insights report and its annotations |
| `cloud` | The report for SafeDep Cloud: a gzip stream of protobuf frames, in the cloud report contract of `safedep/api` (`safedep.messages.vet.cloudreport.v1`). `--report cloud` sends it to SafeDep Cloud and prints the URL of the scan. See [`vet scan`](cmd/scan.md). `--report cloud=FILE` writes the exact bytes that an upload sends, so you can read them before you send. It is binary, so `-o cloud` exits 2 |

Every format lists the findings in one order. The findings of the attack controls come first, then
the most severe. A long list of critical vulnerabilities does not push an attack out of the table.
A finding of an attack control has an `attack` field in JSON, with its technique and its MITRE
ATT&CK ids. SARIF tags it `attack` and `external/mitre-attack/<id>`.

A vulnerability finding of a scan that computed reach shows it in every format: a REACH column in
the table, the last column of `plain`, a Reach column in `markdown`, the `reach` property in SARIF
and the `reach` object in JSON. The value names its evidence, as `called (3 hops)`, `not called`,
`imported (no symbol data)` or `unknown (budget)`. The table shows the riskiest reach of a row, so a
called vulnerability never hides behind one that is not called. A target with no source code has no
REACH column, and the scan view says `Reach: not computed, the target has no source code`. The scan
view also names the symbol bundle and counts each reach and each cause. The call graph search
covers the whole target. In a target with two `go.mod` files that require one module, a call from
one project makes the finding of the module `called` in both.

For a Go module, the dependency graph comes from the code. vet reads the import blocks of the Go
files of the project and of each module of the build list. It finds a module in `vendor`, in the
directory of a local `replace` inside the target, or in the module cache. It runs no build and
downloads nothing, so run `go mod download` before a scan. A module with no source on the disk is
open: vet does not know what it imports. A package that only an open module can reach is `unknown (no
dependency source)`, and the scan warns with `module_graph`. A path in the graph starts at a
module that the code of that `go.mod` imports. A path from a module that only the test files of that
`go.mod` import, and that no other import reaches, is from tests only. A `tool` directive of
`go.mod` counts as an import, because `go tool` builds and runs the code of the tool. Each Go
program links the standard library, so its findings are `imported`. The `vendor/modules.txt` of a
module gets the graph of its `go.mod`. A module of `vendor/modules.txt` that is not in the build
list gives no graph and a `module_graph` warning. Run `go mod vendor` to refresh the list. cache.db keeps the imports of each module version of the
module cache, so a later scan, or another `go.mod` of the same scan, does not read them again.

For a module of a `go.work` workspace, vet uses the build list of the workspace, as the go command
does. Another module of the workspace is local code: an import of it passes on the imports of its
code. vet finds the `go.work` as the go command does, from the `GOWORK` environment variable or the
parents of the module directory. It does not read a `GOWORK` that `go env -w` sets. Run
`go mod download` in the workspace: vet builds no graph when the build list needs a `go.mod` that is
not on the disk. A finding gives the version that its `go.mod` requires, and the workspace can
build a higher version. The reach then describes the code of the version that the workspace builds.

vet builds no graph for a `go.mod` with a `go` directive below 1.17, for a workspace module outside
the target, or for a workspace with an `exclude` directive. The findings of a `go.mod` with no graph
keep `unknown (no graph)`.

For a Python manifest, as `requirements.txt`, `pyproject.toml` or a lockfile, the dependency graph
also comes from the code, when the target has a virtual environment. vet reads the import statements
of the Python files of the project and of each distribution in the site-packages directory of the
environment: the one that `VIRTUAL_ENV` names, or `.venv`, `venv` or `env` with a `pyvenv.cfg` under
the target, or under the directory of the manifest, as a service of a monorepo has. The project is
that directory. vet runs no Python and downloads nothing, so install the project before a scan, as
`pip install -r requirements.txt` or `uv sync`. A distribution whose imports vet cannot read is open:
one with an extension module, one that imports a computed name, or one that imports a module that no
distribution holds outside a `try` statement that catches `ImportError`. A package that only an open
distribution can reach is `unknown (no dependency source)`, and the scan warns with `module_graph`. A
distribution that the manifest does not list, as a dependency of a dependency that
`requirements.txt` leaves out, passes its imports on. A package of the manifest that is not
installed is open, and so is a second version of a name that a lockfile lists for another
environment. vet builds no graph when the target has no virtual environment, when the environment
holds another version of a package that the code reaches, or when the code of the project imports a
module that no distribution holds. The findings then keep `unknown (no graph)`, and the scan says
why.

At the function level, the code of a Python dependency is the distribution of its name at its
version in the site-packages directory of the environment of the target. The standard library of the
interpreter of the environment, which the `home` line of `pyvenv.cfg` names, joins the search, so a
path through a function of the library is a call in the graph. The call graph trusts the type hints
of the code as it trusts TypeScript types. An editable install of the project is the project itself,
so it is no dependency code. vet never says `not called` for a Python package yet: the reach corpus
in `test/reach` still has a call that the search misses.

Each package in a report has a `purl`. It follows the purl-spec type definition of its ecosystem,
and it keeps the version as the manifest writes it. `name` and `version` hold the canonical form
that vet compares.

A capability of a crypto signature holds its crypto assets in `crypto_assets`. An asset has the
`algorithm`, the `parameter` (a key size, a curve or a parameter set), `key_bits`, `hash`, `mode`,
`padding`, `operation`, `root`, `library` and its calls in `occurrences`. The `json` and `jsonl`
reports list at most 1,000 calls of one asset, the first in file and line order, and
`occurrence_count` holds the number of all its calls. A CBOM component lists the same 1,000 calls in
its evidence, and the property `safedep:crypto:occurrences` holds the number when it cuts calls. A
scan with a crypto profile keeps every call in the saved scan, so each call still gives its finding.
A scan with no profile gives no crypto finding, so it keeps only these 1,000 calls. A render of a
report file, as `vet report show FILE`, counts the uses from `occurrence_count`, and `vet report
capability list` says how many calls the file does not list. A count of files reads only the calls
that the file lists. In pull request mode, an added call after the first 1,000 is not in the asset of
the file, and its finding is. A field that vet does not
know is absent, also `algorithm`, as for `crypto.createHash(options.hashAlgo || 'sha256')`. A call
that takes the algorithm by name from a variable, as `hashlib.new(name)`, gives an asset only with a
crypto profile. When the code can give two or more key sizes, `parameter` is the smallest of them.
`root` marks a key that the code makes for a root or CA certificate. `library` names the package of
the scan that provides the callee, with its version, as `cryptography 43.0.1`, or with its name
alone when the manifest gives no version. A module of the standard library gives `stdlib`, and a
module that no package of the scan provides gives its own name. A call with no import, as PHP
`md5()` or Ruby `OpenSSL::Digest.new`, has no `library`. An asset with two libraries lists both.
Each occurrence has the `function` that holds the call, `not_security` when the call says that it is
not a security use, as `usedforsecurity=False`, and `test` when the call is in a test file. In pull
request mode each occurrence has `change`: `UNCHANGED` when the base has a call of the same asset
and callee in the same file and function, and `ADDED` when it does not. A second call of one asset
in one function is `ADDED`. vet first pairs a head call with a base call that has the same line
text, then pairs the calls that are left in line order. So a new call above an old call is the
`ADDED` one, and a call whose arguments change stays `UNCHANGED`. vet does not follow a renamed
file, so its calls are `ADDED`. With a crypto profile, each asset also has `status`, `rule`,
`rules`, `fix`, `deprecated_after`, `disallowed_after` and `sources`, and `header.scan.crypto` names
the profile and the rules version. A finding of the `crypto` family has a `crypto` object with the
facts, the status, the rule, the profile and the use. See [crypto-rules.md](crypto-rules.md).

With a crypto profile, the table and the markdown report do not list each quantum-vulnerable crypto
use. They count the uses that the change did not add in one summary, with the command that lists
them:

```text
Crypto  broken or not approved: 49 uses, 39 not in the table
        quantum-vulnerable: 23 uses (RSA 12, ECDSA P-256 8, X25519 3), 5 with unknown key size or curve
        unknown algorithm: 4 uses
        vet report capability list --tag broken --tag not-approved
        vet report capability list --tag quantum-vulnerable
        vet report capability list --tag unknown
```

A scan with a preset, as `vet scan --preset cbom`, shows a crypto table in place of the summary:

```text
Crypto: 23 uses in 5 files, 4 need action (profile nist-ir-8547)
```

The table has one row for each crypto asset that is not acceptable, with the columns `STATUS`,
`ALGORITHM`, `OPERATION`, `WHERE` and `LIBRARY`. It lists broken, then not approved, then
quantum-vulnerable, then unknown assets, and at most 20 rows. A hint counts the acceptable uses.

A label names the algorithm, and the curve when the parameter is a curve. The line names at most 3
labels. A broken or a not approved use stays in the table, and so does a use that the change adds or
that fails the gate. The summary of the table also counts the broken and the not approved uses, and
says how many of them the row limit of the table cuts, with the command that lists them. Each quantum-vulnerable use is still a `low` finding in JSON, SARIF and the
pull request comment, and `vet report show --all` lists each one.

`header.scan.skipped` lists the enrichers that the config turned off, as `insights` and `malysis`.
The checks that need their data did not run, and stderr, the gate line, the table and the markdown
report say so, and so does the pull request comment. `header.scan.preset` names the preset of
`vet scan --preset`.

A SARIF log of a scan with skipped checks has its own category in `runs[0].automationDetails.id`:
`vet/skipped-<enrichers>/`, as `vet/skipped-insights-malysis/`. A preset adds its name, as
`vet/preset-cbom-skipped-insights-malysis-actionrefs/`. So two logs share a category only when the
same checks did not run. GitHub code scanning replaces the alerts of an analysis only with a
log of the same category. So a log with fewer checks does not close the alerts of a full scan as
fixed. The upload step of GitHub sets its `category` input only when the log has no category. The
log also names the checks that did not run in `runs[0].invocations[0].toolExecutionNotifications`,
and lists the enrichers in `runs[0].properties.skipped`. Each SARIF result of a crypto finding has
the crypto facts in `properties.crypto`.

## Debug log

`--debug` writes the debug log of vet and of its libraries on stderr, with the rich view off.
`--log FILE` appends the same log to a file as JSON lines, for a support case. Stdout keeps the
report in both cases, so `vet scan --debug -o json | jq` still works. `-v` shows more of the view
and no log line. `--debug` and `-q` cannot be used together.

## Saved scans

vet saves each scan in its state directory. These commands read the saved scans, with no new scan:

| Command | Does |
| --- | --- |
| `vet report show` | Renders the last scan, or writes it in another format |
| `vet report show last --policy FILE` | Applies a new gate to the last scan |
| `vet report list` | Lists the scans of the current directory |
| `vet report diff` | Compares the findings of two scans |
| `vet report finding show ID` | Shows one finding with its evidence |
| `vet report capability list` | Lists the AI and crypto capabilities |
| `vet report root list` | Lists the entry points of the call graph search |

A scan that stops, for example with Ctrl-C or a lost connection, continues on the next run.
`vet state show` prints the state directory and the retention rules. `vet state delete` deletes
scans or the enrichment cache.

## Configuration

vet reads `config.yml` from the user config directory, then the `VET_*` variables, then the flags.
`vet config show` prints the path and each value with its source. A config file inside the scanned
target changes nothing. `vet config schema get` prints the JSON Schema of the file.
