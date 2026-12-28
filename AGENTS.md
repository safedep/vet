# AGENTS.md

This file gives guidance to AI coding agents that work on vet. `.claude/CLAUDE.md` imports it, so
Claude Code loads it. Git ignores a `CLAUDE.md` at the root.

## Build and test

```bash
make check     # the gate before a push: build, vet for each OS, tests, lint, hermetic acceptance
make fmt       # format with the gci and gofumpt rules of the lint
make golden    # rewrite the golden files and the report schemas, then read the diff
go test ./internal/engine/ -run TestName -count=1   # one test
```

- Run `make check` before each push. CI runs the same steps.
- `make check` lints only the lines that changed since `origin/v2`. Set `LINT_BASE` for another base.
- `make golden` sets `UPDATE_GOLDEN=1` and `UPDATE_SCHEMA=1`. Commit a golden change only when the
  output change is the purpose of the commit.
- The acceptance suite runs the real binary against an in-process stub, with no network. It needs the
  build tag: `go test -tags acceptance ./test/acceptance/ -run TestAcceptance/scan/output`.
- A bug fix needs a test that fails without the fix. Run the test against the old code before you
  commit.

## Find what exists before you write it

Read [docs/glossary.md](docs/glossary.md) before you name a thing. It names each concept of vet and
the code that owns it. Use its term and its type. Do not add a second word or a second type for a
concept that it lists. When a change adds a concept, or overrules a term, update the glossary in the
same pull request.

vet and `dry` already have most of the parts that a change needs. Search before you add a type, a
helper or a list. Each row is the one place for its concern.

| Concern | Use |
| --- | --- |
| Terminal output: messages, tables, panels, progress, prompts, banner | `internal/tui/...`, which wraps `dry/tui`. Look in `dry/tui` first for a missing part. |
| A report or data output that needs a mode-aware drawing: the table format, a printer table, a list on stdout | `internal/tui/page`, with the mode from `output.DataMode`. A file or a pipe gets ASCII while stderr is rich. |
| Stderr view of a scan: steps, diagnostics, gate line | `internal/view` |
| What a person sees first in a report: findings in order, diagnostics, what a change adds | `internal/overview`. The view and the sinks read it. |
| Stdout data in the `-o` format | `internal/tui/printer` |
| Untrusted text on a terminal (package names, paths from a repository) | `internal/tui/escape` |
| Log lines of vet and of its libraries | `github.com/safedep/dry/log`. `app.InitLog` sends them to stderr with `--debug` and to a file with `--log`. Do not write to the standard `log` package. |
| The list of built-in plugins with a config section | `internal/plugins/builtin`. Do not list plugins by hand. |
| The extractor set of a scan, declared and installed packages | `internal/plugins/extractors` (`For`), with `internal/plugins/extractors/installed` |
| Control plugins, report formats | `internal/plugins/controls`, `internal/plugins/sinks` |
| Attack techniques, their MITRE ATT&CK ids and corpus groups | `internal/technique`. An attack control names its technique in `plugin.ControlInfo.Technique`. |
| Enrichers and their cache settings | `internal/plugins/enrichers` |
| The ecosystems whose package names vet sends to SafeDep, and the wire form of a package for a SafeDep API | `internal/plugins/internal/egress`. `egress.Wire` is the only builder of the wire form outside `model` (`TestWireFormGoesThroughEgress`). The cloud report sends every package name on purpose and does not ask egress. FOU-690 decides the names of private models. |
| The JSON Schema of plugin options | `internal/plugins/internal/optschema` |
| Config: struct, defaults, layers, validation, lockdown | `internal/config` |
| Global flags, exit codes, usage errors | `internal/app` |
| Scan state, scan files, enrichment cache | `internal/state` |
| Wiring of one scan from the config | `internal/runner` |
| A path pattern of `scan.exclude` or of a policy suppression | `internal/pathglob` |
| A token in a git URL | `git.Redact` in `internal/plugins/sources/git`, and `git.RedactText` for each URL in a line of text |
| GitHub token and client | `internal/github` |
| The GitHub Actions lockfile, `.github/workflows/actions.lock` | `internal/github/actionslock`, which wraps the parser of GitHub |
| The CI platform and the change that it builds, the adapters that write to it, and the setup files of `vet ci` | `internal/ci` |
| Package identity: compare, key, order, PURL and the wire form of a package version | `model.PackageVersion`. It wraps the `dry/api/pb` rules. |
| SPDX license expressions: parse, compare, allow and deny, the OSI and FSF sets | `internal/spdxlicense`, which wraps `dry/policy/spdxlicense`. Do not import the dry package from another package. |
| Source code: parse, walk, and what a JavaScript name or call stands for | `safedep/code` (`parser.ParseBytes`, `pkg/ts`, `lang/ecmascript`), only from `internal/plugins/enrichers/codeusage` and `internal/plugins/internal/hiddencode`. Do not import a tree-sitter grammar. |
| Model files: parts, the read budget, the split step, model views, model checks and their signals | `internal/plugins/internal/modelfile/...`. A view is one sub-package of `view`. A check is one file in `checks` and one entry in the list of its family. The `model` control in `internal/plugins/controls/model` maps the signals to findings. The `model/file` extractor in `internal/plugins/extractors/modelfile` gives a `model` manifest for each model file. |
| Report types and the JSON Schema of the report | `report` |
| Crypto: canonical names, the rule table and the profiles, the crypto use checks | `internal/crypto/names`, `internal/crypto/rules`, `internal/crypto/use`. A new crypto API is a `crypto` block in a signature and a `want` line in a fixture. A new advisory is rows in `internal/crypto/rules`. The skill `.claude/skills/vet-crypto-signature` has both flows, and `test/cryptocorpus` measures them on real code. |
| Golden file comparison in tests | `internal/golden` |
| Sample report for sink and view tests | `plugin/plugintest` |

When two places need the same list or the same logic, move it to one package and make both read it.
If the duplicate can come back, add a test in `internal/archtest` that fails on it.

## Rules

`internal/archtest` and `.golangci.yml` enforce the import rules. A failure there means the code is in
the wrong package. Move the code. Do not change the rule to make the test pass.

- Only `internal/tui` imports `dry/tui`. `internal/tui` imports no other vet package.
- Only the enrichers and the cloud plugins import the SafeDep API contract. `model` and `egress` import
  only its package messages.
- Only the `codeusage` enricher and the hidden-code check import `safedep/code` and `go-tree-sitter`.
  No package imports a tree-sitter grammar. `safedep/code` gives the grammar and parses with limits.
- Only `model` imports the identity rules of `dry/api/pb`. Compare package versions with `Equal`,
  `Key` or `Compare`, never with the name and version strings or the PURL. The PURL is for display
  and for the wire.
- Only `egress.Wire` calls `RawProto` or builds a package message. A remote API gets the raw name
  and version and applies its own rules.
- Only `plugin`, the extractors and the sources import Scalibr.
- The public packages `model`, `finding`, `report` and `plugin` import nothing from `internal`.
- Only `internal/plugins/builtin` and `internal/runner` import both the controls and the sinks.
- A model view, splitter or check (`internal/plugins/internal/modelfile/...`) imports no `net`, no
  `os/exec`, no control, no enricher, no `finding` and no `plugin`. Only the `artifact` package opens a
  file. No package imports `text/template` or `html/template`: parse a template with
  `text/template/parse`. The model control imports no view and no splitter. The SDK is in layers:
  `artifact`, the views, `split` and `check`, `checks`, then `scan` (`TestModelfileLayers`). A
  control imports no `net/http` and no `grpc`.
- Read [docs/DEVGUIDE.md](docs/DEVGUIDE.md) before you add, rename or remove a command or a flag.
  Obey each rule that it marks **(lint)**. Use the skill `.claude/skills/vet-commands/SKILL.md`.
- A new user-facing guarantee gets an acceptance script and its row in `test/acceptance/catalog.yaml`.
  See [test/acceptance/README.md](test/acceptance/README.md).
- A change to an attack detection adds cases to the evasion corpus and commits the diff of
  `test/evasion/coverage.md`. See [test/evasion/README.md](test/evasion/README.md).
- A new detection with a risk of false positives starts as a control that warns, not an attack
  control. It becomes an attack control in a change that shows a clean false-positive run. See
  [test/falsepositive/README.md](test/falsepositive/README.md).
- An enricher that changes how it maps data bumps its `Version`, so the cache drops the old results.
- Use `testify` and table-driven tests.
- `test/release` keeps a v2 build out of the release channels of v1. Users of v1 run the `latest`
  container image. Never write the `latest` image tag, the latest GitHub release or the
  `vet` cask from the v2 branch. The release workflow `release-edge.yml` runs on a push to `v2`. It
  publishes only a commit that a merged pull request brought in.

## Commits

Write the subject as one short sentence in the imperative, as in `Send the endpoint inventory to
SafeDep Cloud`. A docs-only change starts with `docs:`. The body says what was wrong and why the
change fixes it. A commit or a pull request does not need a Linear issue id.

Older commits start with a Linear issue id, as in `[FOU-424]`, or with a task id of the vet v2 plan,
as in `[2b.6]`. The plan, with the decisions and the gap table, is
`docs/specs/2026-10-02-vet-v2-plan.md` in `safedep/control-tower`.

## Writing

Write in ASD-STE100, Simplified Technical English. This applies to code comments, user-facing
messages, commit messages, pull requests and docs.

- One sentence, one idea.
- Use the active voice and name the actor.
- Cut every word that does no work.
- Do not end a message with a full stop right after a value that a user copies: a path, a scan
  id, a config key, a flag or a command. Put the value earlier in the sentence, or end the message
  with the value and no full stop.
- Only the rich mode of the terminal shows Unicode, and it gets each glyph from `internal/tui`. All
  other output is ASCII: the report formats, the pull request comment, and the plain and agent
  modes. Separate facts with lines, lists, table columns, commas or parentheses. Do not write a
  middle dot, an arrow, an ellipsis character or an emoji.
- Say SafeDep Threat Intel in user-facing text. Malysis is an internal name. The plugin and the
  config key keep the name `malysis`.
