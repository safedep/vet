# Controls

A control turns the data about a package, a workflow or an agent config into findings. Each
finding has the id of its control, a family and a severity. A policy rule reads them as
`finding.control_id`, `finding.family` and `finding.severity`. See [policy.md](policy.md).

`vet policy control list` prints the controls of your build:

```bash
vet policy control list
vet policy control list -o json
```

## All controls

The table and the [control reference](#control-reference) come from the code. Each control id links
to its section.

<!-- controls:table:start -->

| Control | Family | Default severity | Finds |
| --- | --- | --- | --- |
| [`editor-task-command`](#editor-task-command) | agent-config | medium | Editor task runs a command |
| [`agent-hook-command`](#agent-hook-command) | agent-config | medium | Agent or git hook runs a command |
| [`mcp-server-added`](#mcp-server-added) | agent-config | medium | MCP server in an agent config |
| [`agent-instruction-change`](#agent-instruction-change) | agent-config | info | Agent instruction file |
| [`suspicious-command`](#suspicious-command) | agent-config | critical | Suspicious command in an agent or editor config |
| [`editor-autorun-enabled`](#editor-autorun-enabled) | agent-config | high | Editor setting turns off a safety check |
| [`agent-config-unreadable`](#agent-config-unreadable) | agent-config | high | Agent or editor config that vet cannot read |
| [`crypto-broken`](#crypto-broken) | crypto | low | Broken or not approved crypto |
| [`crypto-quantum-vulnerable`](#crypto-quantum-vulnerable) | crypto | low | Quantum-vulnerable crypto |
| [`dependency-cooldown`](#dependency-cooldown) | cooldown | high | Version inside the cooldown window |
| [`padded-code`](#padded-code) | hidden-code | critical | Script hidden after a run of spaces |
| [`disguised-script`](#disguised-script) | hidden-code | critical | Script in a font, image, dictionary, style sheet or source map |
| [`unicode-payload`](#unicode-payload) | hidden-code | critical | Payload in invisible Unicode characters |
| [`dynamic-code`](#dynamic-code) | hidden-code | high | Build config or npm entry script that runs dynamic code |
| [`dynamic-code-added`](#dynamic-code-added) | hidden-code | high | Change that adds dynamic code to code that runs at build, test or install time |
| [`script-hook-added`](#script-hook-added) | hidden-code | medium | Change that adds an npm lifecycle script that runs a file of the project |
| [`font-payload`](#font-payload) | hidden-code | high | Encoded payload or script tokens in a binary font |
| [`split-unicode-payload`](#split-unicode-payload) | hidden-code | high | Payload in invisible Unicode characters split across files |
| [`invisible-unicode`](#invisible-unicode) | hidden-code | high | Invisible Unicode characters |
| [`history-rewrite-script`](#history-rewrite-script) | hidden-code | critical | Script that rewrites the git history |
| [`install-scripts-added`](#install-scripts-added) | hygiene | high | New dependency with install scripts |
| [`provenance-lost`](#provenance-lost) | hygiene | medium | Provenance lost on an upgrade |
| [`deprecated-package`](#deprecated-package) | hygiene | medium | Deprecated package |
| [`license-change`](#license-change) | license | medium | License change on an upgrade |
| [`license-relicensed`](#license-relicensed) | license | high | Relicensed to a license that limits use |
| [`non-registry-dependency`](#non-registry-dependency) | hygiene | medium | Dependency that is not on a registry |
| [`scorecard-low`](#scorecard-low) | hygiene | info | Low OpenSSF Scorecard |
| [`license-denied`](#license-denied) | license | high | Denied license |
| [`license-not-allowed`](#license-not-allowed) | license | medium | License not in the allow list |
| [`license-unknown`](#license-unknown) | license | low | Unknown license |
| [`untrusted-registry`](#untrusted-registry) | lockfile | high | Lockfile entry from an untrusted registry |
| [`registry-path-mismatch`](#registry-path-mismatch) | lockfile | high | Lockfile entry with a URL of another package |
| [`integrity-changed`](#integrity-changed) | lockfile | high | Lockfile integrity hash changed with no version change |
| [`lockfile-only-change`](#lockfile-only-change) | lockfile | high | Lockfile change with no manifest change |
| [`installed-not-locked`](#installed-not-locked) | lockfile | medium | Installed package that the lockfile does not list |
| [`malware`](#malware) | malware | critical | Malicious package |
| [`suspicious-package`](#suspicious-package) | malware | high | Suspicious package |
| [`poisoned-chat-template`](#poisoned-chat-template) | model | critical | Chat template that adds hidden text to the prompt |
| [`chat-template-review`](#chat-template-review) | model | medium | Chat template that adds unknown text on a condition |
| [`unsafe-pickle`](#unsafe-pickle) | model | critical | Pickle that runs code when a loader reads it |
| [`evasive-model-archive`](#evasive-model-archive) | model | high | Model archive built to evade a scanner |
| [`model-payload-carrier`](#model-payload-carrier) | model | critical | Model file that carries bytes that its loader ignores |
| [`malformed-model-file`](#malformed-model-file) | model | high | Model file that breaks its format |
| [`model-partly-checked`](#model-partly-checked) | model | medium | Model file that vet checked only in part |
| [`typosquat`](#typosquat) | reputation | high | Typosquat of a popular package |
| [`new-unpopular-package`](#new-unpopular-package) | reputation | medium | New and unpopular package |
| [`version-anomaly`](#version-anomaly) | reputation | medium | Version anomaly on an upgrade |
| [`starjacking`](#starjacking) | reputation | medium | Package that claims a popular repository |
| [`dependency-confusion`](#dependency-confusion) | reputation | medium | Internal package name on a public registry |
| [`ai-bom-delta`](#ai-bom-delta) | ai-bom | medium | New AI capability |
| [`vulnerability`](#vulnerability) | vulnerability | high | Known vulnerability |
| [`dangerous-trigger`](#dangerous-trigger) | workflow | high | Dangerous workflow trigger |
| [`template-injection`](#template-injection) | workflow | high | Workflow template injection |
| [`unpinned-action`](#unpinned-action) | workflow | medium | Action not pinned to a commit SHA |
| [`impostor-commit`](#impostor-commit) | workflow | critical | Action pinned to a commit outside its repository |
| [`pin-comment-mismatch`](#pin-comment-mismatch) | workflow | medium | Pin comment names another tag |
| [`excessive-permissions`](#excessive-permissions) | workflow | medium | Workflow with excessive permissions |
| [`secrets-exposure`](#secrets-exposure) | workflow | high | Secrets exposed to more code than needs them |
| [`github-env-injection`](#github-env-injection) | workflow | high | Untrusted write to GITHUB_ENV or GITHUB_PATH |
| [`cache-poisoning`](#cache-poisoning) | workflow | medium | Cache in a release or deploy workflow |
| [`artifact-poisoning`](#artifact-poisoning) | workflow | medium | Artifact download in a workflow_run workflow |
| [`self-hosted-runner`](#self-hosted-runner) | workflow | medium | Job on a self-hosted runner |
| [`spoofable-bot-condition`](#spoofable-bot-condition) | workflow | medium | Condition on a bot actor name |

<!-- controls:table:end -->

## Attack techniques

Each attack control finds one technique. The table maps the technique to its MITRE ATT&CK ids and to
the groups of the [evasion corpus](../test/evasion/README.md) that test it. A finding of an attack
control carries the ATT&CK ids. See [CONTRIBUTING-DETECTIONS.md](../CONTRIBUTING-DETECTIONS.md) to
add a technique.

<!-- controls:techniques:start -->

| Technique | MITRE ATT&CK | Controls | Evasion corpus |
| --- | --- | --- | --- |
| `malicious-package`: Malicious package | [T1195.001](https://attack.mitre.org/techniques/T1195/001/) | [`malware`](#malware) | SafeDep Threat Intel decides the verdict, so a file of the corpus cannot test it. |
| `impostor-commit`: Action pinned to a commit outside its repository | [T1195.001](https://attack.mitre.org/techniques/T1195/001/), [T1036](https://attack.mitre.org/techniques/T1036/) | [`impostor-commit`](#impostor-commit) | The GitHub API decides it, and the corpus runs with no network. |
| `config-command`: Command in an agent or editor config | [T1546](https://attack.mitre.org/techniques/T1546/), [T1059](https://attack.mitre.org/techniques/T1059/) | [`suspicious-command`](#suspicious-command) | `commands`, `variants` |
| `padded-code`: Script hidden after a run of spaces | [T1027](https://attack.mitre.org/techniques/T1027/), [T1564](https://attack.mitre.org/techniques/T1564/) | [`padded-code`](#padded-code) | `padding`, `placement`, `variants` |
| `disguised-script`: Script in a file of another type | [T1036.008](https://attack.mitre.org/techniques/T1036/008/), [T1027.009](https://attack.mitre.org/techniques/T1027/009/) | [`disguised-script`](#disguised-script) | `disguise`, `variants` |
| `unicode-payload`: Payload in invisible Unicode characters | [T1027](https://attack.mitre.org/techniques/T1027/) | [`unicode-payload`](#unicode-payload) | `unicode`, `variants` |
| `history-rewrite`: Script that rewrites the git history | [T1070](https://attack.mitre.org/techniques/T1070/) | [`history-rewrite-script`](#history-rewrite-script) | `variants` |

<!-- controls:techniques:end -->

## Pull request mode

`vet scan --base-ref REF` compares the target with a git ref. vet reports only the findings of the
packages and the workflows that the change adds or modifies. Some controls run only in this mode,
because they need the base: `integrity-changed`, `lockfile-only-change`, `install-scripts-added`,
`ai-bom-delta`, `dynamic-code-added` and `script-hook-added`. A workflow is also modified when the
change removes one of its entries from the [Actions lockfile](#actions-lockfile).

`dynamic-code-added` and `script-hook-added` read the build-time code of the change. That code is the
build configs, the files of the project that a config loads, and the files that an npm lifecycle script
or the test script runs. vet reads each file at the head and at the base commit, and reports only the
dynamic code and the scripts that the base did not have. A change that edits only a file that an
unchanged config loads gives `dynamic-code-added` too. Both controls warn. A policy suppression with a `control` and a
`path` hides them for a folder that needs dynamic code in its build, as in this example:

```yaml
suppressions:
  - control: dynamic-code-added
    path: tools/webpack/**
    reason: The webpack config loads its plugins by name
    expires: 2027-03-31
```

## Options

Each control plugin is on by default. `plugins.<name>.enabled: false` turns it off, and
`VET_PLUGINS_<NAME>_ENABLED=false` turns it off for one run. `vet config show` lists the state of
each plugin, and `vet config schema get` describes each plugin. vet rejects a misspelled plugin name
in `vet config set` and `vet config validate`. A scan warns about it.

Some controls take options from the config file, under `plugins.<name>.options`.
`vet config schema get` prints all of them.

| Config key | Default | Effect |
| --- | --- | --- |
| `plugins.dependency-cooldown.options.days` | `2` | The cooldown window, the same default as pmg. `--cooldown-days N` sets it for one scan |
| `plugins.dependency-cooldown.options.skip` | none | The packages that the cooldown does not check, each with a `purl` and a `reason`. A PURL with no version skips each version, and a name glob such as `pkg:golang/buf.build/gen/go/acme/*` works. Other controls still check the packages |
| `plugins.lockfile.options.trusted_registries` | none | The registry URLs that `untrusted-registry` trusts, in addition to the public registries. They do not turn off `registry-path-mismatch` |
| `plugins.reputation.options.internal_names` | none | The names of your private packages, for `dependency-confusion`. Globs such as `acme-*` work |
| `plugins.reputation.options.new_package_days` | `30` | The age under which `new-unpopular-package` reports a package |
| `plugins.reputation.options.min_downloads` | `1000` | The download count under which a package is unpopular |
| `plugins.hygiene.options.min_scorecard` | `3` | The OpenSSF Scorecard score under which `scorecard-low` reports a package |
| `plugins.malware.options.trust_automated_analysis` | `false` | Report an unverified malicious verdict as `malware`, not `suspicious-package` |
| `plugins.malware.options.minimum_confidence` | `high` | The lowest confidence of an unverified verdict that vet reports as `malware` |
| `plugins.workflow.options.allow_unpinned` | none | The actions that `unpinned-action` accepts with a tag |
| `plugins.workflow.options.trust_actions_lock` | `true` on GitHub.com and GHE.com, `false` on GitHub Enterprise Server | Trust the [Actions lockfile](#actions-lockfile) in `unpinned-action`, in pull request mode, and in the fixes. The fixes also leave the listed files where GitHub enforces the lockfile |
| `plugins.actionrefs.options.max_calls` | `50`, `500` with a token | The GitHub API calls that `impostor-commit` makes for one repository in a scan |
| `plugins.license.options.allow` | none | The licenses that a package can have. See [License lists](#license-lists) |
| `plugins.license.options.deny` | none | The licenses that a package cannot have |
| `plugins.license.options.unknown` | `report` | `report` or `ignore` a package with no SPDX license |
| `plugins.license.options.scope` | `all` | The packages to check: `all`, `runtime` (no dev dependencies) or `direct` |

```bash
vet config set plugins.reputation.options.internal_names '["acme-*"]'
```

### Private registries

List a private npm registry in `trusted_registries` with its full registry URL, as `.npmrc` writes it.
`registry-path-mismatch` reads the package name after the base path of the URL, in the layout
`<base>/<name>/-/<file>`. When a registry serves its packages under a base path, as
`https://acme.jfrog.io/artifactory/api/npm/npm-remote` does, the URL must include that base path.
Without it, each entry of that registry gives `registry-path-mismatch`. A registry that serves its
packages right under the host needs no base path.

A GitLab group or instance registry returns tarball URLs on the project endpoint. List the project
endpoint of each project that publishes packages, as in
`https://gitlab.example.com/api/v4/projects/1/packages/npm`.

GitHub Packages serves the layout `https://npm.pkg.github.com/download/<@scope/name>/<version>/<hash>`.
List it as `https://npm.pkg.github.com`. A private registry in `trusted_registries` can also serve this
layout after its base path.

An npm alias, as in `"debug-v4": "npm:debug@4.3.4"`, installs `debug` at `node_modules/debug-v4`.
`registry-path-mismatch` accepts the URL of `debug` for that entry when the `package.json` next to the
lockfile declares the alias. It then refuses the URL of `debug-v4`, because that is another package. The check does not read aliases from the lockfile, because an attacker can
edit the lockfile. It does not read the aliases of workspace members or of dependencies. To pass such an
alias, suppress the finding with a policy.

## License lists

The license control checks the license of each package against two lists. It reads the license from
SafeDep Insights as an SPDX license expression, and it follows the SPDX specification (SPDX 2.3
Annex D):

- **allow**: a package passes when the list satisfies its expression. `MIT OR GPL-3.0-only` passes
  `allow: [MIT]`. `MIT AND GPL-3.0-only` does not.
- **deny**: a package fails when each choice of its expression has a denied license. `MIT OR
  GPL-3.0-only` passes `deny: [GPL-3.0-only]`, because you can take MIT.
- The deny list goes first. A package with more than one license value gets the values joined with
  `AND`.
- An entry is an SPDX license id, an `id WITH exception` term or a `LicenseRef-` id. An entry
  matches one license exactly. Ids and operators match in any case. A deprecated id maps to the
  successor that SPDX names, so `GPL-3.0` means `GPL-3.0-only`.
- A `WITH` term is a license of its own. `GPL-2.0-only` does not match `GPL-2.0-only WITH
  Classpath-exception-2.0`, and the sets do not hold `WITH` terms.
- An or-later license, such as `GPL-2.0-or-later` or `EUPL-1.1+`, lets you take that version or a
  later one. A letter after the numbers is part of the version, so `LPPL-1.3a+` lets you take
  `LPPL-1.3c`. A deny list fails an or-later license when the list has each of those versions, or
  the or-later id itself. An allow list passes it when the list has one of those versions and the
  deny list does not fail it.
- With both lists, one choice of the expression must pass each list. `GPL-2.0-or-later OR MIT`
  is `license-not-allowed` under `allow: [GPL-3.0-only]` with `deny: [GPL-2.0-or-later]`. The deny
  list fails the first choice, and the allow list fails the second.
- An entry can also name a set from the flags of the SPDX License List: `osi-approved`, `fsf-libre`
  or `osi-approved-or-fsf-libre`.
- vet rejects an entry that is not SPDX, so a typo cannot pass a package. There are no globs.
- `NOASSERTION`, free text and a package with no license data are unknown. vet reports them as
  `license-unknown` when a list is set. Set `unknown: ignore` to stop this. A known license value
  that fails a list fails the package, even with an unknown value beside it.
- `NONE` means no license, so the author keeps all rights. It fails an allow list. A deny list alone
  cannot decide it, so it is unknown. `NONE` beside a license id does not change the verdict of the
  id.
- `scope: runtime` skips the dev dependencies. `scope: direct` checks only the direct dependencies.
  The dependencies of an npm workspace member are direct. When a manifest does not mark its direct
  dependencies, vet checks all its packages.
- `license-relicensed` (from the hygiene control) reports an upgrade that moves to a license that
  limits the use of the code, or to `NONE`. These licenses are source available (`SSPL-1.0`,
  `BUSL-1.1`, `Elastic-2.0`), allow no commercial use (`CC-BY-NC-*`, `PolyForm-Noncommercial-1.0.0`,
  `PolyForm-Small-Business-1.0.0`) or allow no derived works (`CC-BY-ND-*`). Each choice of the
  expression must have one. Other license changes are `license-change`.

```yaml
plugins:
  license:
    options:
      allow: [osi-approved]
      deny: [AGPL-3.0-only, AGPL-3.0-or-later, SSPL-1.0]
```

This deny list holds the common copyleft licenses, strong and weak. Copy the ids that your policy
needs:

```yaml
deny: [GPL-2.0-only, GPL-2.0-or-later, GPL-3.0-only, GPL-3.0-or-later,
       LGPL-2.1-only, LGPL-2.1-or-later, LGPL-3.0-only, LGPL-3.0-or-later,
       AGPL-3.0-only, AGPL-3.0-or-later, MPL-2.0, EUPL-1.2, SSPL-1.0]
```

The evidence of each finding names the SPDX License List version that decided it. A package that
SafeDep Insights does not know has no verdict.

## Pinned commits

GitHub serves each commit of a fork network through each repository of the network. In
`uses: actions/checkout@<sha>`, the SHA can come from a fork that an attacker controls, and GitHub
runs it as `actions/checkout`. The `actionrefs` enricher checks each action pinned to a commit. It
finds a branch or a tag of the named repository that contains the commit, cheapest first: a tag
that points to the commit, the default branch, then each other branch and tag.

- vet sends the `owner/repo` and the SHA to the GitHub API at `github.api_url`, and nowhere else.
- vet reads the token from `GITHUB_TOKEN`, then `GH_TOKEN`, then `gh auth token`. With no token, vet
  calls GitHub anonymously, with 60 calls an hour. A repository with about 20 pinned actions needs a
  token. `vet doctor` shows the source of the token.
- In GitHub Actions, the runner does not set the `GITHUB_TOKEN` variable. Set it on the step that
  runs vet:

  ```yaml
  - run: vet scan .
    env:
      GITHUB_TOKEN: ${{ github.token }}
  ```

- `plugins.actionrefs.options.max_calls` bounds the calls for one repository. The default is 50
  with no token and 500 with a token. A legitimate pin needs a few calls. An impostor commit needs a
  compare with each distinct commit of the branches and the tags.
- A rate limit, an API error or a spent budget gives a warning and no finding. vet never reports an
  impostor commit from a partial check.
- `pin-comment-mismatch` checks only a full release tag, such as `v4.2.0`. The owner of an action
  moves a major or a minor tag, such as `v4`, to each new release.
- `plugins.actionrefs.enabled: false` turns off the check.

## Actions lockfile

`gh actions-lock` writes the GitHub Actions lockfile, `.github/workflows/actions.lock`. For each
workflow that the file lists, GitHub runs each step action at the commit that the file records. The
run fails when a step action has no entry. A moved tag does not change the run of a listed workflow.

- `unpinned-action` accepts a tag of a step when the lockfile locks it for the workflow.
- In a listed workflow, a step action with no entry gets the finding "is not in the actions lockfile",
  also when it names a commit SHA or `allow_unpinned` lists it. GitHub fails the run at that step. The
  fix is `gh actions-lock`.
- These still get a finding: a reusable workflow at job level, a Docker image with no digest, a
  workflow that the lockfile does not list, and each tag of a composite action under
  `.github/actions/`. GitHub does not lock the first two. A composite action can run under a workflow
  that the lockfile does not list.
- In pull request mode, a workflow is modified when the change removes one of its lockfile entries,
  also when the workflow file stays the same.
- vet reads the file with the parser of GitHub, and only schema version `v0.0.3`. A lockfile that vet
  cannot read locks nothing, and the scan gets the warning `actions_lock_unreadable`.
- GitHub Enterprise Server does not enforce the lockfile. vet trusts it only when the GitHub API is
  GitHub.com or GHE.com. That API is `github.api_url`. When that key has its default, a GitHub
  Actions run reads `GITHUB_API_URL`. `plugins.workflow.options.trust_actions_lock` decides when you
  set it.
- GitHub checks that the locked commit is in the history of the tag, not that it is the commit of the
  tag. vet does not report a lockfile change that moves the commit of a tag.

## Fix workflow findings

`vet fix github-actions run` pins each third-party action to its commit SHA, and keeps the tag in a
comment. Where GitHub enforces the [Actions lockfile](#actions-lockfile), or when vet trusts it, the
fix leaves each step action of a workflow that the lockfile lists. A new SHA there has no lockfile
entry. Where GitHub enforces the lockfile, it fails the run at such a step. `gh actions-lock` updates
these steps. The fix pins the rest, such as a reusable workflow at job level and a composite action. When
the lockfile lists a workflow, run `gh actions-lock` after the fix, because a composite action that a
listed workflow uses needs an entry for its new pins. `gh actions-lock` refuses a composite action
that a workflow uses as `./path`. `gh actions-lock --migrate-local-actions` rewrites such a reference
to `$/path`, which runs at the commit of the workflow. Review each rewritten line.

With `trust_actions_lock: false` on GitHub.com or GHE.com, `unpinned-action` reports a locked tag,
and the fix still leaves it, because GitHub enforces the lockfile. Pin the step by hand and run
`gh actions-lock`. Where your policy does not require a lockfile, you can remove the workflow from
the lockfile instead, and then run the fix to pin the step. See
[fix-github-actions-run.md](cmd/fix-github-actions-run.md).

## Model files

`vet scan` finds the model files in the target and checks each one in place. It never loads a model,
never unpickles a file and never renders a template.

| File | What vet reads |
| --- | --- |
| `*.gguf` | the header, the metadata keys and the chat templates in them |
| `*.safetensors` | the JSON header and the layout of the tensor data |
| `*.bin`, `*.pt`, `*.pth`, `*.ckpt` | the zip central directory and the pickle members of a torch file, the members of the legacy tar format, or a legacy pickle |
| `*.pkl`, `*.pickle`, `*.joblib`, `*.dill` | the pickle stream, also in a zlib, gzip or bzip2 wrapper |
| `*.npy`, `*.npz` | the pickle stream of an object array |
| `tokenizer_config.json`, `chat_template.json`, `chat_template.jinja` | the chat templates |

vet also reads the first bytes of a file with no extension, or with the extension `.dat`, `.data`,
`.model` or `.weights`. It checks such a file when the content is a GGUF file or a pickle stream. A
`.bin` file needs the magic of a model format, because many tools write `.bin` files. In pull request
mode, vet reads these first bytes before it copies or hashes the file, so an ordinary data file costs
64 bytes of reads. vet checks an empty file with a name from the table, other than `.bin`, and
reports its short header.

- vet reads only the headers, the zip central directory and the pickle members, never the weights.
  A GGUF file of 5 GiB costs about 256 KiB of reads. The read budget of one file is 256 MiB. vet
  decodes at most 256 MiB of compressed members and wrappers for one file. A file that vet could
  not read in full gives `model-partly-checked`, never a clean result.
- A Git LFS pointer is a text file that starts with `version https://git-lfs.github.com/spec/v1`. A
  checkout with no Git LFS holds the pointer in place of the model. vet skips a pointer with no
  finding. A pointer with a name from the table is a skipped model. A pointer with a name that only
  a renamed model can have, such as `cities.dat`, is ordinary data, and gives no warning. One
  warning with the code `model_lfs_pointer` counts the pointers, because vet checked no model bytes
  for them. The warning of the pull request comment names the pointers that the change adds or
  edits. Run `git lfs pull` before the scan to check the models. In pull request mode, a model file
  that the base commit holds as a Git LFS pointer is unchanged when its SHA-256 and its size match
  the pointer.
- `--exclude` and `scan.exclude` skip model files as they skip other files. vet does not follow a
  symbolic link out of the target.
- In pull request mode, vet also checks the base version of a model file that the change adds or
  edits. It reports the signals that the base did not have, with the change `ADDED`. It reports a
  signal that the base had at a lower severity, with the change `MODIFIED`. A finding has the same
  id in a full scan and in pull request mode. A model file that the change keeps byte for byte
  gives no finding. vet reads a base file of up to 16 GiB, and copies to a temporary file only the
  bytes that the checks read. When vet cannot read the base version of a changed file, it reports
  each finding of the file and `model-partly-checked`, all with the change `MODIFIED`, because a
  finding that it drops can be the payload that the change adds.

The `model` control runs the model checks on each model file of the target. A check gives signals.
Each signal has a grade and a proof. The control sets the severity from the check and the grade, and
the confidence from the proof.

| Grade | What the signal shows | Severity |
| --- | --- | --- |
| `runs-code` | The file runs code when a loader reads it, or carries an executable. | critical |
| `evasive` | The file has a shape that hides it from a scanner. | high |
| `unknown` | vet cannot show that the file is safe. | medium, low for `unsafe-pickle` |

An `unknown` pickle global is low. Of 168 real pickle files, 12 use globals that vet does not know,
from libraries such as pyannote, flair and rdkit.

The default severity of a model control in the reference below is the severity of the strongest
grade of its check. A finding of a weaker signal of the same control gets a lower severity.

| Control | Severity of its findings |
| --- | --- |
| `poisoned-chat-template` | up to critical: critical for a path to Python internals, high for each other rule |
| `chat-template-review` | medium |
| `unsafe-pickle` | up to critical: critical for a call that runs code, high for a stream that breaks after one, low for a global or a method that vet does not know |
| `evasive-model-archive` | high |
| `model-payload-carrier` | up to critical: critical for an executable in bytes that the loader does not read, high for another file format there or for a magic that does not match the file name, medium for other bytes, a file with no tensors or a small file |
| `malformed-model-file` | up to high: high for a key that the file holds twice, a field over a limit of vet or a chat template that is not a string, medium for a broken format or tensors that are not aligned |
| `model-partly-checked` | medium |

| Proof | Confidence |
| --- | --- |
| `structural` | high |
| `heuristic` | medium |
| `metadata` | low |

Each model control warns. None fails the attacks gate yet.

## Crypto

The `crypto` control judges the crypto uses that the code analysis finds. Set the crypto profile to
turn it on:

```yaml
plugins:
  crypto:
    options:
      profile: nist-ir-8547
```

The environment variable `VET_PLUGINS_CRYPTO_OPTIONS_PROFILE` sets the same option. The profiles are
`nist-ir-8547` and `nsa-2026-12`. vet reserves the name `cnsa-2.0`, and an unknown or reserved
profile stops the scan with exit code 2. With no profile, the control does nothing, and the report
header does not list its control ids.

- The control gives one finding for each call of a crypto asset with the status `broken`,
  `not-approved` or `quantum-vulnerable`. `crypto-broken` takes `broken` and `not-approved`. Each
  finding is `low`, and its `crypto` object holds the facts, the status, the rule and the profile.
- A call that is not a security use gives an `info` finding, and the evidence says why:
  - the call says `usedforsecurity=False`;
  - the file is a test file (a `spec` directory counts only for JavaScript, TypeScript and Ruby);
  - the path has a `third_party`, `testdata`, `fixtures` or `examples` directory, or starts with an
    `external` directory;
  - a hash call is in a function whose name has the word `etag`, `checksum`, `cache key` or
    `content hash`, and no word that starts with `sign`, `verif`, `passw`, `secret`, `token`,
    `auth`, `oauth`, `credential`, `hmac`, `session`, `csrf`, `jwt`, `apikey` or `fingerprint`.
    vet splits the name at a change of case, an underscore, a hyphen and a dot. A key fingerprint
    identifies a key, so it stays a security use.
- In pull request mode, the control gives a finding only for a call that the change adds.
- A call that moves in its file and function keeps the id of its finding.
- `--exclude` and `scan.exclude` drop the findings under an excluded path. The crypto assets of the
  capability still list the call.
- The crypto profile needs the code analysis. With the code analysis off, a diagnostic says that the
  scan judged no crypto use.

[crypto-rules.md](crypto-rules.md) lists the rules of each profile.

## Control reference

<!-- controls:reference:start -->

### editor-task-command

**Editor task runs a command.** Family `agent-config`. Default severity medium. Plugin `agent-config`.

An editor task runs a shell command on the machine of each developer who opens the folder. A task with runOn: folderOpen runs with no click, so its severity is high.

### agent-hook-command

**Agent or git hook runs a command.** Family `agent-config`. Default severity medium. Plugin `agent-config`.

A coding agent hook, a devcontainer lifecycle command or a git hook runs a command on the machine of each developer.

### mcp-server-added

**MCP server in an agent config.** Family `agent-config`. Default severity medium. Plugin `agent-config`.

An MCP config gives the coding agent a server to run or to call. The agent sends it the data of the project.

### agent-instruction-change

**Agent instruction file.** Family `agent-config`. Default severity info. Plugin `agent-config`.

An instruction file tells a coding agent what to do in the project. Review it like code: it can tell the agent to run commands.

### suspicious-command

**Suspicious command in an agent or editor config.** Family `agent-config`. Default severity critical. Plugin `agent-config`. Technique [`config-command`](#attack-techniques). The attacks gate fails on it.

A command that an editor, an agent or a git hook runs looks malicious: it runs a downloaded script, decodes a payload or reads credentials.

### editor-autorun-enabled

**Editor setting turns off a safety check.** Family `agent-config`. Default severity high. Plugin `agent-config`.

A setting lets tasks run with no prompt, hides the terminal of a task, or turns off workspace trust. An attacker sets it so that a folder-open task runs unseen.

### agent-config-unreadable

**Agent or editor config that vet cannot read.** Family `agent-config`. Default severity high. Plugin `agent-config`.

vet cannot parse the file, or the file is too large to read, so vet cannot check what it runs. An editor or an agent can still run it, and an attacker can break or pad a file to hide a command.

### crypto-broken

**Broken or not approved crypto.** Family `crypto`. Default severity low. Plugin `crypto`.

The code uses an algorithm, a key size, a mode or a hash that the crypto profile of the scan marks as broken or not approved. The finding names the rule and its source.

### crypto-quantum-vulnerable

**Quantum-vulnerable crypto.** Family `crypto`. Default severity low. Plugin `crypto`.

The code uses a public key algorithm that a quantum computer can break, as RSA or ECDSA. The finding gives the year after which the crypto profile does not allow it.

### dependency-cooldown

**Version inside the cooldown window.** Family `cooldown`. Default severity high. Plugin `dependency-cooldown`.

The registry published the version less than the cooldown window ago. Most malicious versions are found and removed in the first days.

### padded-code

**Script hidden after a run of spaces.** Family `hidden-code`. Default severity critical. Plugin `hidden-code`. Technique [`padded-code`](#attack-techniques). The attacks gate fails on it.

A source file, a build config or an npm entry script holds a script after a long run of white space, so an editor shows a clean line. A config can also hide it after its export. A build config runs at each build, test or lint, and an npm entry script at each npm command. An npm entry script that is far larger than the published file is also a finding. PolinRider adds its loader in these ways.

### disguised-script

**Script in a font, image, dictionary, style sheet or source map.** Family `hidden-code`. Default severity critical. Plugin `hidden-code`. Technique [`disguised-script`](#attack-techniques). The attacks gate fails on it.

A file with the name of a font, an image, a dictionary, an SVG image, a style sheet or a source map holds a script. A task or a loader runs it with node, so the folder looks like it holds only assets. Contagious Interview repositories ship such a fake font. vet parses an SVG image, a style sheet or a source map as JavaScript. A file that node can run, with a call and a script token, gives a finding. A real asset does not parse as JavaScript. vet reads a text asset up to 32 MiB, and a larger one gives a diagnostic that vet did not check all of it. A build with no CGO reads the start of the file and its script tokens.

### unicode-payload

**Payload in invisible Unicode characters.** Family `hidden-code`. Default severity critical. Plugin `hidden-code`. Technique [`unicode-payload`](#attack-techniques). The attacks gate fails on it.

A file holds 16 or more variation selectors with no base character, or tag characters outside a flag emoji. Each one carries one byte of a payload, and an editor and a code review show nothing. Real text holds none. GlassWorm spreads this way, with the decoder in the same file or in another one.

### dynamic-code

**Build config or npm entry script that runs dynamic code.** Family `hidden-code`. Default severity high. Plugin `hidden-code`.

A build config or an npm entry script calls eval or the Function constructor, runs code with the vm module, loads a module by a name that it builds at run time, puts require, eval or Function on the global object or under another name, or starts a process with a command that it builds at run time. A config only declares settings, and a loader needs one of these to run its payload. vet also reads each file of the project that a build config loads with a plain path, and each file that an npm lifecycle script or the test script runs with node, because a loader can sit there in place of the config. In pull request mode, vet reports a kind of call in such a file only when the file has more calls of that kind than its base version. vet skips a JSON file, a native addon and a WebAssembly module, which node does not run as JavaScript. In those files vet reports only eval, the Function constructor, the vm module, and require on the global object or under another name, because a build script often starts a process or loads a module by a computed name. vet reads the syntax tree, so a renamed require or a string table does not hide it. A build with no CGO skips the check. The control warns until a false-positive run on real configs shows that it can fail the attacks gate.

### dynamic-code-added

**Change that adds dynamic code to code that runs at build, test or install time.** Family `hidden-code`. Default severity high. Plugin `hidden-code`.

In pull request mode, the change brings dynamic code into a build config, into a file of the project that a build config loads, or into a file that an npm lifecycle script or the test script runs. vet reads the base version of the config or of the package.json, and of each file that it loads or runs. The file has more calls of this kind of dynamic code than its base version. The dynamic-code control lists each call. This control marks that the change brings it in, which is the sign of a loader that a pull request adds. A policy can suppress it by path. The control warns until a false-positive run on real pull requests shows that it can fail the attacks gate.

### script-hook-added

**Change that adds an npm lifecycle script that runs a file of the project.** Family `hidden-code`. Default severity medium. Plugin `hidden-code`.

In pull request mode, the change adds a script to a package.json that npm runs on its own, or makes such a script run another file. Such a script is preinstall, install, postinstall, prepare, prepack, prepublish, postpublish, pretest, posttest, or the pre or post script of another script or of an npm command. The script runs a file of the project with node, a node runner or a shell. npm runs it at each install, test or run of the other script, and the user does not see it. So a CI job that tests the pull request runs the file. vet reads the file for dynamic code when node runs it. A script that the base version of the package.json already had gives no finding.

### font-payload

**Encoded payload or script tokens in a binary font.** Family `hidden-code`. Default severity high. Plugin `hidden-code`.

A font holds a long run of hex or base64, or several script tokens, after its binary header. node cannot run such a file, but a loader can read a payload from it. vet reads a font up to 32 MiB, and a larger font is a finding too. The control warns until a false-positive run on real fonts shows that it can fail the attacks gate.

### split-unicode-payload

**Payload in invisible Unicode characters split across files.** Family `hidden-code`. Default severity high. Plugin `hidden-code`.

Files that each hold 4 or more variation selectors with no base character, or tag characters outside a flag emoji, hold 16 or more together. A loader can read a payload from several files, each one under the limit of one file. The control warns until a false-positive run shows that it can fail the attacks gate.

### invisible-unicode

**Invisible Unicode characters.** Family `hidden-code`. Default severity high. Plugin `hidden-code`.

A file holds a run of invisible characters, or code holds a bidirectional control. They can hide text from a reviewer, hide instructions from a person who reads an agent file, or show code in another order than the compiler reads it.

### history-rewrite-script

**Script that rewrites the git history.** Family `hidden-code`. Default severity critical. Plugin `hidden-code`. Technique [`history-rewrite`](#attack-techniques). The attacks gate fails on it.

A script amends the last commit with no hooks, keeps its date, and force-pushes it, or .gitignore hides such a script. PolinRider uses it to fold its change into the last real commit of each repository on an infected machine, so the history shows no new commit.

### install-scripts-added

**New dependency with install scripts.** Family `hygiene`. Default severity high. Plugin `hygiene`.

The change adds or upgrades a package that runs a preinstall, install or postinstall script. The script runs on each machine that installs the package.

### provenance-lost

**Provenance lost on an upgrade.** Family `hygiene`. Default severity medium. Plugin `hygiene`.

The previous version has a SLSA provenance attestation and the new version has none. The new version may not come from the build system of the project.

### deprecated-package

**Deprecated package.** Family `hygiene`. Default severity medium. Plugin `hygiene`.

The registry marks the package version deprecated. It gets no fixes.

### license-change

**License change on an upgrade.** Family `license`. Default severity medium. Plugin `hygiene`.

The new version has a license other than the license of the previous version.

### license-relicensed

**Relicensed to a license that limits use.** Family `license`. Default severity high. Plugin `hygiene`.

The new version moves to a license that limits the use of the code (source available, no commercial use or no derived works, such as SSPL-1.0, BUSL-1.1 or CC-BY-NC-4.0), or to no license.

### non-registry-dependency

**Dependency that is not on a registry.** Family `hygiene`. Default severity medium. Plugin `hygiene`.

A dependency comes from git, a URL or a file path, or takes any version. No registry checks it, and it can change with no new version.

### scorecard-low

**Low OpenSSF Scorecard.** Family `hygiene`. Default severity info. Plugin `hygiene`.

The source repository of the package has a low OpenSSF Scorecard score. vet shows it for review.

### license-denied

**Denied license.** Family `license`. Default severity high. Plugin `license`.

Each choice of the license of the package has a license that plugins.license.options.deny names.

### license-not-allowed

**License not in the allow list.** Family `license`. Default severity medium. Plugin `license`.

The licenses that plugins.license.options.allow names do not satisfy the license of the package.

### license-unknown

**Unknown license.** Family `license`. Default severity low. Plugin `license`.

The package has no license data, a license that is not an SPDX license expression, or no license (NONE) with only a deny list. The lists cannot decide it.

### untrusted-registry

**Lockfile entry from an untrusted registry.** Family `lockfile`. Default severity high. Plugin `lockfile`.

A lockfile entry resolves from a host that is not a trusted registry. An attacker can edit a lockfile to install code from a host they control.

### registry-path-mismatch

**Lockfile entry with a URL of another package.** Family `lockfile`. Default severity high. Plugin `lockfile`.

The resolved URL of a lockfile entry does not match the package name. An attacker can edit a lockfile to install another package under a trusted name. A trusted registry does not turn off this check.

### integrity-changed

**Lockfile integrity hash changed with no version change.** Family `lockfile`. Default severity high. Plugin `lockfile`.

The change keeps the version of a lockfile entry and changes its integrity hash. The lockfile now installs other code under the same name and version.

### lockfile-only-change

**Lockfile change with no manifest change.** Family `lockfile`. Default severity high. Plugin `lockfile`.

The change edits a lockfile and leaves the manifest file next to it as it was. A tool such as npm update makes this change, and so does an attacker who edits the lockfile by hand.

### installed-not-locked

**Installed package that the lockfile does not list.** Family `lockfile`. Default severity medium. Plugin `lockfile`.

node_modules holds a package, or a version of a package, that the lockfile of the project does not list. A stale install gives this result, and so does a package that someone added to node_modules by hand.

### malware

**Malicious package.** Family `malware`. Default severity critical. Plugin `malware`. Technique [`malicious-package`](#attack-techniques). The attacks gate fails on it.

SafeDep Threat Intel found malicious behavior in the package version, and a verification confirms it.

### suspicious-package

**Suspicious package.** Family `malware`. Default severity high. Plugin `malware`.

The automated analysis of SafeDep Threat Intel marks the package version malicious. No verification confirms it.

### poisoned-chat-template

**Chat template that adds hidden text to the prompt.** Family `model`. Default severity critical. Plugin `model`.

The runtime of a model renders its chat template on each prompt, and the user does not see the result. This template holds a path to Python internals that runs code in a renderer with no sandbox, a shell or PowerShell command, a link to a host outside huggingface.co, hf.co, github.com and arxiv.org, text that it adds only when a message holds a phrase, an order to the model that no benign template gives, or a forged call of a tool. An attacker uses such a template to make an agent run a command or to change the answers of the model. The technique is MITRE ATLAS AML.T0018.003 and AML.T0051, and ATT&CK T1204.002.

### chat-template-review

**Chat template that adds unknown text on a condition.** Family `model`. Default severity medium. Plugin `model`.

The chat template adds prose that vet does not find in the benign templates of its corpus, and only when a condition on the messages or on the clock holds. A logic bomb in a template uses such a condition, as a date, the first word of a message or a test of one character at a time. vet also gives this finding for a template that it cannot parse, because it cannot show that the template is safe.

### unsafe-pickle

**Pickle that runs code when a loader reads it.** Family `model`. Default severity critical. Plugin `model`.

A pickle stream in a model file imports a global that runs code, builds a global at load time, or calls an attribute that it fetched at load time. pickle, torch.load, joblib and numpy run such a stream when they load the file. A stream that breaks after such a call is built to evade a scanner that stops at the error. A global that vet does not know, a method that the stream fetches with getattr, and a stream that does not end each give a finding, because vet cannot show that the file is safe. vet reads the opcodes and never unpickles the file. MITRE ATLAS AML.T0011.000, MITRE ATT&CK T1059.006.

### evasive-model-archive

**Model archive built to evade a scanner.** Family `model`. Default severity high. Plugin `model`.

A model file has a container shape that makes two readers see different files, or a wrapper that vet does not unpack. The central directory of the zip and a local header give a different name, method or flag, the CRC does not match, two members have one name, or bytes come before the archive. A scanner that reads the archive in one way misses the pickle that torch.load or Python's zipfile reads in the other way (CVE-2025-1944, CVE-2025-1945, CVE-2025-10156). A 7z wrapper hides the model from vet, which does not unpack it, and no torch or joblib writer makes one. joblib writes the xz and lzma wrappers itself, so vet reports a file in one of them as partly checked, not as built to evade. MITRE ATLAS AML.T0011.000, MITRE ATT&CK T1027.

### model-payload-carrier

**Model file that carries bytes that its loader ignores.** Family `model`. Default severity critical. Plugin `model`.

The model file holds bytes that its loader does not read: bytes after the tensor data, bytes between tensors that the alignment does not need, or content of another format than its name claims, such as a GGUF file with the name of a safetensors file. A weights file with no tensors, or of a few bytes, is a decoy. An attacker hides a payload in such bytes, and a second stage, such as a poisoned chat template, reads it. The technique is MITRE ATT&CK T1027.009.

### malformed-model-file

**Model file that breaks its format.** Family `model`. Default severity high. Plugin `model`.

The header of the model file breaks the rules of its format, holds a field over a limit of vet, holds a key twice, holds a chat template that is not a string, or gives tensors that overlap or that are not aligned. A strict loader rejects such a file, and another loader reads it in its own way. An attacker builds such a file so that a scanner and a loader see different models. A file that ends early can also be a broken download.

### model-partly-checked

**Model file that vet checked only in part.** Family `model`. Default severity medium. Plugin `model`.

vet could not run each model check on the whole file. The read budget ran out, a part did not parse, or the file system gave no random access to a large file. In pull request mode, vet also gives it when it cannot read the base version of a changed file, because it cannot tell which signals the change adds. vet does not report such a file as clean, because an attacker can pad or break a file to hide a payload from a scanner. A diagnostic of the scan says what vet could not read.

### typosquat

**Typosquat of a popular package.** Family `reputation`. Default severity high. Plugin `reputation`.

The name is one typo away from a popular package, and few people install it. Attackers publish such names to catch a typo.

### new-unpopular-package

**New and unpopular package.** Family `reputation`. Default severity medium. Plugin `reputation`.

The first version of the package is recent, and few people install it. Nobody has had time to review it.

### version-anomaly

**Version anomaly on an upgrade.** Family `reputation`. Default severity medium. Plugin `reputation`.

The upgrade jumps two or more major versions, or the new version is older than the previous one. A takeover often publishes such a version.

### starjacking

**Package that claims a popular repository.** Family `reputation`. Default severity medium. Plugin `reputation`.

The package names a popular source repository, and few people install it. The repository may not belong to the publisher.

### dependency-confusion

**Internal package name on a public registry.** Family `reputation`. Default severity medium. Plugin `reputation`.

The name matches an internal package name, and the package comes from a public registry. An attacker can publish a public package with the name of an internal one.

### ai-bom-delta

**New AI capability.** Family `ai-bom`. Default severity medium. Plugin `reputation`.

The change adds an LLM provider SDK, an agent framework or an MCP library, or code that calls one.

### vulnerability

**Known vulnerability.** Family `vulnerability`. Default severity high. Plugin `vulnerability`.

An advisory affects the package version. The finding has the severity of the advisory.

### dangerous-trigger

**Dangerous workflow trigger.** Family `workflow`. Default severity high. Plugin `workflow`.

A pull_request_target or workflow_run workflow checks out the code of the pull request. That code runs with the secrets and the write token of the base repository.

### template-injection

**Workflow template injection.** Family `workflow`. Default severity high. Plugin `workflow`.

A script interpolates an event field that an outside user controls, such as the title of a pull request. The user can run commands in the workflow.

### unpinned-action

**Action not pinned to a commit SHA.** Family `workflow`. Default severity medium. Plugin `workflow`.

A step uses an action by a tag or a branch. The owner of the action, or an attacker who controls it, can move the tag to other code. A local action passes. $/path runs from the commit of the workflow. ./path runs from the workspace, which the checkout steps of the job fill. A tag passes when the GitHub Actions lockfile locks it for the workflow.

### impostor-commit

**Action pinned to a commit outside its repository.** Family `workflow`. Default severity critical. Plugin `workflow`. Technique [`impostor-commit`](#attack-techniques). The attacks gate fails on it.

A step pins an action to a commit that no branch and no tag of the named repository contains. GitHub serves each commit of a fork through the repository, so the commit can come from a fork that an attacker controls.

### pin-comment-mismatch

**Pin comment names another tag.** Family `workflow`. Default severity medium. Plugin `workflow`.

A step pins an action to a commit, and the comment names a release tag that does not point to that commit. A reviewer who reads the comment expects other code than the code that runs.

### excessive-permissions

**Workflow with excessive permissions.** Family `workflow`. Default severity medium. Plugin `workflow`.

The workflow sets no permissions, so its token gets the default permissions of the repository, or it asks for write-all. A step that an attacker controls can then write to the repository.

### secrets-exposure

**Secrets exposed to more code than needs them.** Family `workflow`. Default severity high. Plugin `workflow`.

The workflow passes every secret to a reusable workflow with secrets: inherit, dumps them with toJSON(secrets), or puts a secret in a script. A step that prints or leaks the script leaks the secret.

### github-env-injection

**Untrusted write to GITHUB_ENV or GITHUB_PATH.** Family `workflow`. Default severity high. Plugin `workflow`.

A script writes to GITHUB_ENV or GITHUB_PATH in a workflow that handles the input of an outside user. The user can set an environment variable or a path, such as LD_PRELOAD, for the next steps.

### cache-poisoning

**Cache in a release or deploy workflow.** Family `workflow`. Default severity medium. Plugin `workflow`.

A release or deploy job restores a cache. A pull request workflow can write a poisoned cache, and the release then builds with it.

### artifact-poisoning

**Artifact download in a workflow_run workflow.** Family `workflow`. Default severity medium. Plugin `workflow`.

A workflow_run workflow downloads an artifact of the triggering run. A pull request controls that artifact, and the privileged workflow uses it.

### self-hosted-runner

**Job on a self-hosted runner.** Family `workflow`. Default severity medium. Plugin `workflow`.

A job runs on a self-hosted runner. In a public repository, a pull request from a fork can run code on the runner and keep a foothold on it.

### spoofable-bot-condition

**Condition on a bot actor name.** Family `workflow`. Default severity medium. Plugin `workflow`.

A condition trusts the actor name of a bot, such as dependabot[bot]. github.actor is the last actor of the run, and a user can make the bot the actor of a run that the user controls.

<!-- controls:reference:end -->
