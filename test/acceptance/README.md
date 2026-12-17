# vet acceptance suite

The suite runs the real `vet` binary through user-facing commands and checks that vet keeps its
promises. Every script is hermetic by default: it calls no network. A script under the `live`
category calls production and runs only when `ACCEPTANCE_LIVE=1` is set.

The unit tests own functions and packages. `plugintest` owns the plugin API. This suite owns the
guarantees of the real binary.

## Files

```text
test/acceptance/
  catalog.yaml          the guarantee inventory: id, category, tier, guarantee, labels
  catalog.go            the catalog schema, the loader, the feature id and the selector
  commands.go           the script commands: execexit, expandenv, replace, capture
  sandbox.go            the per-script home and the script conditions
  integrity_test.go     TestCatalogIntegrity (runs under go test ./...)
  acceptance_test.go    TestAcceptance, the real-binary harness (//go:build acceptance)
  report/               joins JUnit results with the catalog into a Markdown report
  scripts/
    <category>/<capability>/<name>.txtar
```

The parts have the `dry/acceptance` shape, so that they can move to dry later (decisions D17).

## Run

```bash
go test -tags acceptance ./test/acceptance/ -run TestAcceptance
ACCEPTANCE_CATEGORY=report go test -tags acceptance ./test/acceptance/
ACCEPTANCE_LABELS=gate,agent go test -tags acceptance ./test/acceptance/
VET_BIN=/path/to/vet go test -tags acceptance ./test/acceptance/
```

The harness builds `./cmd/vet` when `VET_BIN` is not set. It builds with the dry build tag
`safedep_testseam`. `.github/workflows/acceptance.yml` builds `VET_BIN` with the same tag. With this
tag, vet reads the shared managed file from `$SAFEDEP_TEST_MANAGED_DIR/cloud.yml`, so a script can
test managed mode without root. A release build never has this tag. `TestReleaseBuildHasNoTestSeam`
in `test/release` fails if a release file mentions it. `TestAcceptance` still stops on a host that
has a shared managed file, because a script that does not set the variable would read that file.

## Feature id

The feature id of a script is its path under `scripts/` without `.txtar`:

```text
scripts/errors/useful/help-line.txtar   ->   errors/useful/help-line
```

Put every script at least two levels deep. The first segment is the category.

## Add a case

1. Add a script at `scripts/<category>/.../<name>.txtar`.
2. Add a row to `catalog.yaml` with `id`, `title`, `category`, `tier` (P0, P1 or P2), `guarantee`
   and optional `labels`.

That is the whole change. `TestCatalogIntegrity` fails when a script has no catalog row. A row with
no script is a gap. The report shows it, and it does not fail the build.

## Write a script

Scripts are [`testscript`](https://pkg.go.dev/github.com/rogpeppe/go-internal/testscript) files.
`exec vet ...` runs the built binary.

The harness gives each script its own `HOME` under `$WORK/home`, with the XDG directories and the
Windows profile directories under it. No script reads the host config, state, cache or keychain.
`testscript` does not forward the host environment, so `SAFEDEP_*`, `CLAUDECODE`, `AI_AGENT` and
`CI` are unset. A script sets the mode that it tests. `testscript` never gives vet a TTY.

The harness starts one stub SafeDep server for each script and sets `VET_CLOUD_ENDPOINTS_API`,
`VET_CLOUD_ENDPOINTS_COMMUNITY` and `VET_GITHUB_API_URL` to it. It also sets `STUB_URL`, `STUB_ADDR`,
`STUB_ID_TOKEN_URL` and `STUB_ID_TOKEN_REQUEST_TOKEN`, so a script can give vet the workload
identity of a GitHub Actions job whose exchange goes to the stub. The stub answers Insights v2 and
Malysis over gRPC, and the GitHub API over HTTP, from `stub/fixtures/`:

| Service | Fixture | Unknown package or repository |
| --- | --- | --- |
| Insights v2 | `insights/<ecosystem>/<name>@<version>.json` | NotFound |
| Malysis | `malysis/<ecosystem>/<name>@<version>.json` | A completed analysis with no malware |
| GitHub API | `github/<owner>/<repo>.json` with `tags` and `branches` | HTTP 404 |

A fixture holds the protojson of the response. The ecosystem is the enum name without
`ECOSYSTEM_`, in lower case. An Insights fixture with a `packageVersion` answers only a request with
that exact name and version, also on a file system that ignores case.

| Command | Use |
| --- | --- |
| `execexit <code> <cmd>...` | Assert the exact exit code. Every exit-code check uses it, never `! exec` alone. |
| `expandenv <file>...` | Put `$VAR` values from the script environment into a file. |
| `replace <file> <old> <new>` | Edit a file in place. The strings take Go escapes such as `\n`. |
| `capture <var> <regexp> [file]` | Keep a value, such as a scan id, from stdout or a file. |
| `jsonq <file\|stdout> <query> <want>` | Assert one field of a JSON document or of a JSON line. The query is a dotted path, for example `trailer.gate.outcome` or `records.-1.kind`. `len` gives a length. A JSON lines file is an array of its lines. |
| `reportcheck <file\|stdout>` | Check the framing of a `-o json` or `-o jsonl` report: header first, trailer last, `record_count` right. It sets `$RECORDS`. |
| `stub delay\|fail\|calls\|auth\|stop ...` | Control the stub server: slow each answer, fail a service (`insights`, `malysis`, `github`, `exchange`, `endpointsync`) with a gRPC code or with `NotEntitled` (the answer of SafeDep Cloud for a plan without the use case), assert the number of calls, or stop it. `calls` also counts `other` (a call to a service that the stub does not serve), `authenticated` (a request with an authorization header), `idtoken`, `exchange`, `revoke` and `workload` (a request with a workload credential of the stub). `auth` prints the authorization and the tenant of each enrichment call since the last `auth`. |
| `tlsstub start`, then `tlsstub <stub subcommand> ...` | Start a second stub server over TLS, then control it like `stub`. `start` sets `TLS_STUB_URL`, `TLS_STUB_ADDR`, `TLS_STUB_ID_TOKEN_URL` and `TLS_STUB_CERT` (the PEM file of its certificate). The `VET_*` variables still point to the first stub. On Linux only, vet trusts the certificate when `SSL_CERT_FILE` points to the file. |
| `sleep <duration>` | Wait, for example before a signal. |
| `schemacheck <schema> <file\|stdout>` | Validate a JSON document against a JSON Schema file. |
| `mode <path> <octal>` | Assert the permission bits of a file or a directory. Unix only. |
| `imagetar <out.tar> <ref> <dir>` | Write an image tarball with one layer that holds the files of a directory. |

| Condition | True when |
| --- | --- |
| `unix` | The OS is not Windows. Use it for file modes and signals. |
| `git` | The `git` binary is on `PATH`. |
| `docker` | A Docker daemon answers `docker info`. |
| `root` | The process runs as root on Unix. |
| `live` | `ACCEPTANCE_LIVE=1` is set. |
| `testseam` | The vet binary has the build tag `safedep_testseam`, so it reads `SAFEDEP_TEST_MANAGED_DIR`. |

A script under `scripts/live/` gets no stub server. It calls production with the host
`SAFEDEP_API_KEY` and `SAFEDEP_TENANT_ID`, when they are set. `$VET_SRC` is the root of the vet source
tree. `.github/workflows/acceptance.yml` runs the whole suite with `ACCEPTANCE_LIVE=1` each night, on
dispatch and as an advisory check on pull requests into `v2`.

Assert coarse, stable facts: an exit code, a field, a record count.
