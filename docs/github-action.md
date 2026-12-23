# The vet GitHub Action

The vet GitHub Action scans each pull request. When the change adds a package, a workflow or a
finding, the action posts one comment that says what the change adds. It fails the check when the
change adds an attack, such as a malicious package. The step summary holds the full report.

## Set up

Run `vet ci init` in the repository, or copy this file to `.github/workflows/vet.yml`:

```yaml
name: vet
on:
  pull_request:
permissions: {}
concurrency:
  group: vet-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true
jobs:
  vet:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          persist-credentials: false
      - uses: safedep/vet@<commit SHA> # <release tag>
```

Pin the action to the full commit SHA of a release, with the tag in a comment. `vet ci init` writes
the pin of the vet that runs it. Do not use a tag or a branch such as `@v2` as the ref, unless the
GitHub Actions lockfile locks it on GitHub.com or GHE.com. GitHub Enterprise Server does not enforce
the lockfile. vet's own `unpinned-action` control reports such a ref. See
[Actions lockfile](controls.md#actions-lockfile).

`vet ci init` also adds a Dependabot entry with a one day cooldown, so Dependabot moves the pins. When
you use no Dependabot and no Renovate, run `vet ci update` and commit the diff.

### Go projects

vet reads the imports of each Go module that a `go.mod` requires, to tell which modules the code
reaches. It reads them from the `vendor` directory or the module cache, and downloads no module. A
module with no source on the disk makes the reach of each module that it can import `unknown (no
dependency source)`. Download the modules in a step before vet:

```yaml
      - uses: actions/setup-go@b7ad1dad31e06c5925ef5d2fc7ad053ef454303e # v7.0.0
        with:
          go-version-file: go.mod
      - run: go mod download
      - uses: safedep/vet@<commit SHA> # <release tag>
```

A project with a `vendor` directory needs no download.

Then, in the settings of the repository:

- Make the `vet` job a required check in the branch ruleset.
- Add `.github/workflows/` to CODEOWNERS. A pull request can edit its own workflow, so a maintainer
  must review each workflow change.

## Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `version` | `auto` | `auto`, `latest`, `latest-prerelease` or an exact v2 version such as `2.1.0` |
| `release-cooldown` | `24` | Hours that a vet release must age before `auto`, `latest` or `latest-prerelease` installs it. It applies to the vet binary |
| `package-cooldown` | empty | Days that a version of your packages must age before `dependency-cooldown` stops reporting it. Empty keeps the vet default of 2 days. It sets `plugins.dependency-cooldown.options.days` |
| `fail-on` | `attacks` | `attacks`, `none`, `critical`, `high`, `medium` or `low` |
| `policy` | `.github/vet/policy.yml` | The policy file. The action skips it when it does not exist |
| `comment` | `auto` | `auto`, `findings` or `never` |
| `comment-proxy` | `true` | Post the comment of a fork pull request through the SafeDep comment proxy |
| `comment-diagnostics` | `false` | Show in the comment the diagnostics that can hide a finding. See [The comment](#the-comment). It sets `plugins.pr-comment.options.diagnostics` |
| `sarif` | `false` | Write SARIF and upload it to code scanning. The job needs `security-events: write` |
| `config` | empty | The path of a vet config file in the repository, such as `.github/vet/config.yml` in the default setup. In a pull request, vet reads the file at the base commit |
| `args` | empty | More arguments for `vet scan`. The action splits them on white space |
| `github-token` | `${{ github.token }}` | The token for the releases, the comment and the GitHub checks of vet |
| `report-artifact` | `vet-report` | The name of the workflow artifact with the JSON report. The comment prints the command that downloads it. Give each vet step of one run its own name, such as `vet-report-${{ matrix.os }}` for a matrix job. A second artifact with the same name fails to upload, and the comment then points to the first one. Empty uploads no artifact |
| `tenant-id` | empty | The domain of your SafeDep Cloud tenant, such as `acme.safedep.io`. With no `api-key`, vet exchanges the ID token of the job. See [SafeDep Cloud](#safedep-cloud) |
| `api-key` | empty | A SafeDep Cloud API key of the tenant. It needs `tenant-id`, and it takes precedence over the ID token |
| `cache` | `true` | Keep the vet cache directory between runs with `actions/cache`. A scan then reads the unchanged source files and package data from the cache |
| `cloud` | `auto` | `auto`, `true` or `false`. `true` sends the report of the scan to SafeDep Cloud with the credentials of the job. Set `tenant-id` to choose the tenant. `auto` and `false` send nothing in this release. See [SafeDep Cloud](#safedep-cloud) |

The action has two cooldowns for two different things:

- `release-cooldown` is the age of the **vet binary** that the action installs. It protects the
  job from a bad vet release.
- `package-cooldown` is the age of the **package versions** that your pull request adds. The
  `dependency-cooldown` control reports a version that is younger, as a `high` finding. The
  control only reports. A policy rule on `high` findings, or `fail-on: high`, blocks the change.

When the control and a cooldown rule in your policy disagree, each finding says what blocked it,
as "Blocked by policy rule critical-or-high".

To trust the packages of your own organization, skip them in the cooldown in the config file:

```yaml
# .github/vet/config.yml, with config: .github/vet/config.yml
plugins:
  dependency-cooldown:
    options:
      skip:
        - purl: pkg:golang/buf.build/gen/go/acme/*
          reason: Our own SDK, which we test on each release.
```

Or keep the finding in the report and hide it from the gate with a suppression in the policy:

```yaml
suppressions:
  - purl: pkg:golang/buf.build/gen/go/acme/*
    control: dependency-cooldown
    reason: Our own SDK, which we test on each release.
```

For a `pull_request` or `pull_request_target` event, the action reads the config file and the
policy at the base commit, so a pull request cannot turn off a control for its own scan. When the base
has no config file, the action warns and reads none. For a push or a merge queue, the action reads
both files from the checkout. The `config` path is a path in the repository, with no leading `/` and
no `..`.

A suppression with a name glob must name a `control`, so a glob never hides an attack such as
malware.

## Outputs

| Output | Meaning |
| --- | --- |
| `gate` | `pass`, `fail` or `none`. Empty when vet stops with an error |
| `findings` | The count of findings in the report |
| `report` | The path of the JSON report |
| `comment-url` | The URL of the comment, or empty |
| `report-artifact` | The URL of the artifact with the JSON report, or empty |
| `cache-key` | The key of the vet cache entry that the run restored, or empty |

## The gate

The default gate is the attacks gate. It fails on a finding of an attack control: `malware`,
`impostor-commit` or `suspicious-command`. Each other finding is in the comment, and does not fail
the check. Move to a stricter gate in steps:

| Step | Setting | What fails |
| --- | --- | --- |
| Observe | `fail-on: none` | Nothing. The comment and the summary show the findings |
| Attacks | the default | An attack |
| Policy | a policy file | An attack, and each finding that a `fail` rule of the policy matches |

`fail-on: none` adds no gate of its own. A gate that the workflow sets for vet, with `args` or the
`VET_POLICY_FAIL_ON` variable, still applies.

`vet policy init .github/vet/policy.yml` or `vet ci init --policy` writes a starter policy. See
[policy.md](policy.md).

In a pull request, vet reads the policy file at the base commit. So a pull request cannot loosen the
gate of its own check by an edit of the policy. vet prints a notice, and the comment says that the
gate used the base version. A developer tests a policy edit with `vet report show --policy FILE`.

A pull request that replaces a policy of vet v1 with a v2 policy at the same path gets no policy
gate, because the base version does not load. The attacks gate still applies. The comment says so,
and the v2 policy applies after the merge.

## The comment

vet keeps one comment on a pull request, and edits it on each push. The `comment` input sets when vet
posts it. The comment shows:

- a caution box for an attack, with what to do when a person or a CI run installed the package
- the next step: the fix of the first blocking cause, with the file, the end of a wait and the command
- with `comment-diagnostics: true`, a warning box when a check did not complete, when vet cannot read
  a file, when the checkout holds a Git LFS pointer in place of a model, or when vet did not send a
  package to SafeDep. The box leaves out a file that the change does not edit
- the blocking causes, with the fix and a link to the docs of the control. A cause is the findings of
  one control, one gate rule, one fix and one file to edit, so a release with 14 platform packages shows once. An attack
  finding is always a cause of its own
- the other findings in a collapsed section, under one heading for each control
- what the last push resolved, and what it added
- the policy snippet that accepts each cause and no other finding, with a name glob for a release
  and an end date for a cooldown
- a "Wrong result?" link to the [issue form](https://github.com/safedep/vet/issues/new?template=false-positive.yml)

For each blocking cause, vet writes an error annotation at the line to edit, so the cause also shows
in the "Files changed" tab. An attack that the gate does not fail gets a warning annotation. A run
writes at most 10 annotations.

### For AI agents

The comment ends with a closed "For AI agents" block. It is YAML with these keys:

| Key | Value |
| --- | --- |
| `vet-agent` | The version of the block, `v1`. A change that renames or removes a key gets a new version |
| `gate` | `pass`, `fail` or `none` |
| `head` | The head commit that vet checked |
| `skipped` | The enrichers that the config turned off, as `[insights, malysis]`. The checks that need their data did not run |
| `report` | The `gh run download` command that writes the JSON report to `vet-report/report.json` |
| `finding` | The command that shows one finding of that report as JSON |
| `causes` | The causes that the comment shows. Each one has `gate` (`fail`, `warn` or `none`), `control`, `rules`, `fail_on`, `subject` (a PURL or a path), `place` (`file:line`), `fix` (the fix summary of the lead), `fixed_version`, `command`, `wait_until` (RFC 3339, the end of the wait of the cause) and `findings` (the finding ids) |
| `other` | The ids of the findings in the closed list |

A key with no value is not in the block. Each list holds at most 100 ids. The report has each finding.

The comment stays under 12,000 characters, with at most 2,500 outside the collapsed sections. A
larger result shows fewer cards and more one-line items. A vulnerability card shows its reach when the
scan computed it. The report file has each finding.

By default the comment shows no diagnostics, so a short outage of a backend does not put a warning
box on each pull request. The job log and the JSON report always have the diagnostics. To show them
in the comment, set the input:

```yaml
      - uses: safedep/vet@<commit SHA> # <release tag>
        with:
          comment-diagnostics: true
```

Outside the action, set the config key `plugins.pr-comment.options.diagnostics` or the variable
`VET_PLUGINS_PR_COMMENT_OPTIONS_DIAGNOSTICS`. With the option, the "Since the last push" line also
says that a finding can show as resolved when a check did not complete.

`comment: auto` posts a comment when the change adds or upgrades a package or a workflow, or has a
finding. A change that only removes a package gets no new comment. `comment: findings` posts only when the change has a finding. `comment: never`
posts none. vet always edits a comment that exists, so a resolved finding shows.

Two vet steps on one pull request, such as one for each service of a monorepo, need a key each.
Set it in the env of the step:

```yaml
      - uses: safedep/vet@<commit SHA> # <release tag>
        with:
          args: services/api
        env:
          VET_PLUGINS_PR_COMMENT_OPTIONS_KEY: api
```

## The step summary

The step summary is the `markdown` report of the scan. It shows:

- the gate, the rules that block, and the number of packages and findings
- what to do: the steps that clear the blocking findings, or the findings to review when nothing
  blocks. An attack comes first. Then come the upgrades of each manifest, with each version in use and
  the version to take, and then the fix of each other cause. A version that the data does not mark as
  fixed is the latest version. The help and the link of each policy rule that blocks come last
- a table of the blocking findings, with the advisory or the control, the place, the reach and the
  rules that block. Each advisory has a row of its own
- a table of the findings to review: the attacks and the critical and high findings that do not block
- the other findings in a collapsed list for each control, with a link to the docs of the control
- the command that shows the full report

A table and an upgrade step show at most 50 rows, so the summary stays far below the limit of 1 MiB.
The report file has each finding.

## Forks

The token of a pull request from a fork cannot write a comment. For a public repository, vet posts
the comment through the SafeDep comment proxy. The proxy posts it as the SafeDep app, and the footer
says so. vet sends the proxy the comment body, the repository, the pull request number, a tag and the
token of the run.

For a private repository, vet posts no comment from a fork run. The step summary and the job log have
the report. `comment-proxy: false` turns off the proxy for a public repository.

## SafeDep Cloud

With no credentials, vet uses the community endpoints of SafeDep, which have a rate limit. To use the
API endpoints of your SafeDep Cloud tenant, set the `tenant-id` input and give the job the permission
`id-token: write`. The job needs no API key.

```yaml
    permissions:
      contents: read
      pull-requests: write
      id-token: write
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          persist-credentials: false
      - uses: safedep/vet@<commit SHA> # <release tag>
        with:
          tenant-id: acme.safedep.io
```

vet gets an OIDC ID token for the job from GitHub, and exchanges it with SafeDep Cloud for a
short-lived workload credential. vet revokes the credential when the scan ends. A tenant admin must
first link the GitHub organization to the tenant and add a workload trust rule for the repository.

GitHub gives no ID token to a pull request from a fork. The action then warns, and vet uses the
community endpoints. A job with no `id-token: write` permission that is not a fork pull request
fails, and the message names the permission.

When SafeDep Cloud refuses the exchange, the scan continues with no SafeDep Cloud data. A
`workload_exchange_failed` diagnostic gives the reason. `--strict` turns the diagnostic into exit 3.
`vet doctor` runs the exchange too, and its `credentials.exchange` check gives the reason.

To use an API key, set `api-key` with `tenant-id`. The API key takes precedence over the ID token.
The action hides the key in the log. `api-key` with no `tenant-id` fails the step.

```yaml
      - uses: safedep/vet@<commit SHA> # <release tag>
        with:
          tenant-id: acme.safedep.io
          api-key: ${{ secrets.SAFEDEP_API_KEY }}
```

The action gives the credentials to vet only. Later steps of the job do not get them.

`cloud: true` sends the report of the scan to SafeDep Cloud with these credentials
(`vet scan --report cloud`). The job log prints the URL of the scan. A failed upload is a warning,
and the gate sets the exit code. When the vet config sets `plugins.cloud.options.required: true`, a
failed upload fails the job. vet stops before the scan with exit code 2 when it has no credentials,
or when it cannot name the project of the scan, such as in a checkout with no git remote.

The `cloud` input does not change `args`. If `args` already holds `--report cloud`, remove it when
you set `cloud: true`. vet refuses a report format that it gets twice, and stops before the scan.

Set `tenant-id` to choose the tenant. With no `tenant-id`, vet uses a credential that the runner
already has, such as the `SAFEDEP_API_KEY` and `SAFEDEP_TENANT_ID` environment variables or a vet
login. vet then sends the report to the tenant of that credential.

GitHub gives a `pull_request` run from a fork no ID token and no secrets, so that run sends nothing.
With `tenant-id` and no `api-key`, the action then also drops a `SAFEDEP_API_KEY` environment
variable. A fork job that has a credential, such as a `pull_request_target` workflow with the
`api-key` input or with an ID token, sends the report. When neither `api-key` nor `tenant-id` is set,
a fork run sends only with the `SAFEDEP_API_KEY` environment variable. It does not send with a vet
login that the runner holds.

`auto` and `false` send nothing in this release. See [SafeDep Cloud](#safedep-cloud) |

The action has two cooldowns for two different things:

- `release-cooldown` is the age of the **vet binary** that the action installs. It protects the
  job from a bad vet release.
- `package-cooldown` is the age of the **package versions** that your pull request adds. The
  `dependency-cooldown` control reports a version that is younger, as a `high` finding. The
  control only reports. A policy rule on `high` findings, or `fail-on: high`, blocks the change.

When the control and a cooldown rule in your policy disagree, each finding says what blocked it,
as "Blocked by policy rule critical-or-high".

To trust the packages of your own organization, skip them in the cooldown in the config file:

```yaml
# .github/vet/config.yml, with config: .github/vet/config.yml
plugins:
  dependency-cooldown:
    options:
      skip:
        - purl: pkg:golang/buf.build/gen/go/acme/*
          reason: Our own SDK, which we test on each release.
```

Or keep the finding in the report and hide it from the gate with a suppression in the policy:

```yaml
suppressions:
  - purl: pkg:golang/buf.build/gen/go/acme/*
    control: dependency-cooldown
    reason: Our own SDK, which we test on each release.
```

For a `pull_request` or `pull_request_target` event, the action reads the config file and the
policy at the base commit, so a pull request cannot turn off a control for its own scan. When the base
has no config file, the action warns and reads none. For a push or a merge queue, the action reads
both files from the checkout. The `config` path is a path in the repository, with no leading `/` and
no `..`.

A suppression with a name glob must name a `control`, so a glob never hides an attack such as
malware.

## Outputs

| Output | Meaning |
| --- | --- |
| `gate` | `pass`, `fail` or `none`. Empty when vet stops with an error |
| `findings` | The count of findings in the report |
| `report` | The path of the JSON report |
| `comment-url` | The URL of the comment, or empty |
| `report-artifact` | The URL of the artifact with the JSON report, or empty |
| `cache-key` | The key of the vet cache entry that the run restored, or empty |

## The gate

The default gate is the attacks gate. It fails on a finding of an attack control: `malware`,
`impostor-commit` or `suspicious-command`. Each other finding is in the comment, and does not fail
the check. Move to a stricter gate in steps:

| Step | Setting | What fails |
| --- | --- | --- |
| Observe | `fail-on: none` | Nothing. The comment and the summary show the findings |
| Attacks | the default | An attack |
| Policy | a policy file | An attack, and each finding that a `fail` rule of the policy matches |

`fail-on: none` adds no gate of its own. A gate that the workflow sets for vet, with `args` or the
`VET_POLICY_FAIL_ON` variable, still applies.

`vet policy init .github/vet/policy.yml` or `vet ci init --policy` writes a starter policy. See
[policy.md](policy.md).

In a pull request, vet reads the policy file at the base commit. So a pull request cannot loosen the
gate of its own check by an edit of the policy. vet prints a notice, and the comment says that the
gate used the base version. A developer tests a policy edit with `vet report show --policy FILE`.

A pull request that replaces a policy of vet v1 with a v2 policy at the same path gets no policy
gate, because the base version does not load. The attacks gate still applies. The comment says so,
and the v2 policy applies after the merge.

## The comment

vet keeps one comment on a pull request, and edits it on each push. The `comment` input sets when vet
posts it. The comment shows:

- a caution box for an attack, with what to do when a person or a CI run installed the package
- the next step: the fix of the first blocking cause, with the file, the end of a wait and the command
- with `comment-diagnostics: true`, a warning box when a check did not complete, when vet cannot read
  a file, when the checkout holds a Git LFS pointer in place of a model, or when vet did not send a
  package to SafeDep. The box leaves out a file that the change does not edit
- the blocking causes, with the fix and a link to the docs of the control. A cause is the findings of
  one control, one gate rule, one fix and one file to edit, so a release with 14 platform packages shows once. An attack
  finding is always a cause of its own
- the other findings in a collapsed section, under one heading for each control
- what the last push resolved, and what it added
- the policy snippet that accepts each cause and no other finding, with a name glob for a release
  and an end date for a cooldown
- a "Wrong result?" link to the [issue form](https://github.com/safedep/vet/issues/new?template=false-positive.yml)

For each blocking cause, vet writes an error annotation at the line to edit, so the cause also shows
in the "Files changed" tab. An attack that the gate does not fail gets a warning annotation. A run
writes at most 10 annotations.

### For AI agents

The comment ends with a closed "For AI agents" block. It is YAML with these keys:

| Key | Value |
| --- | --- |
| `vet-agent` | The version of the block, `v1`. A change that renames or removes a key gets a new version |
| `gate` | `pass`, `fail` or `none` |
| `head` | The head commit that vet checked |
| `skipped` | The enrichers that the config turned off, as `[insights, malysis]`. The checks that need their data did not run |
| `report` | The `gh run download` command that writes the JSON report to `vet-report/report.json` |
| `finding` | The command that shows one finding of that report as JSON |
| `causes` | The causes that the comment shows. Each one has `gate` (`fail`, `warn` or `none`), `control`, `rules`, `fail_on`, `subject` (a PURL or a path), `place` (`file:line`), `fix` (the fix summary of the lead), `fixed_version`, `command`, `wait_until` (RFC 3339, the end of the wait of the cause) and `findings` (the finding ids) |
| `other` | The ids of the findings in the closed list |

A key with no value is not in the block. Each list holds at most 100 ids. The report has each finding.

The comment stays under 12,000 characters, with at most 2,500 outside the collapsed sections. A
larger result shows fewer cards and more one-line items. A vulnerability card shows its reach when the
scan computed it. The report file has each finding.

By default the comment shows no diagnostics, so a short outage of a backend does not put a warning
box on each pull request. The job log and the JSON report always have the diagnostics. To show them
in the comment, set the input:

```yaml
      - uses: safedep/vet@<commit SHA> # <release tag>
        with:
          comment-diagnostics: true
```

Outside the action, set the config key `plugins.pr-comment.options.diagnostics` or the variable
`VET_PLUGINS_PR_COMMENT_OPTIONS_DIAGNOSTICS`. With the option, the "Since the last push" line also
says that a finding can show as resolved when a check did not complete.

`comment: auto` posts a comment when the change adds or upgrades a package or a workflow, or has a
finding. A change that only removes a package gets no new comment. `comment: findings` posts only when the change has a finding. `comment: never`
posts none. vet always edits a comment that exists, so a resolved finding shows.

Two vet steps on one pull request, such as one for each service of a monorepo, need a key each.
Set it in the env of the step:

```yaml
      - uses: safedep/vet@<commit SHA> # <release tag>
        with:
          args: services/api
        env:
          VET_PLUGINS_PR_COMMENT_OPTIONS_KEY: api
```

## The step summary

The step summary is the `markdown` report of the scan. It shows:

- the gate, the rules that block, and the number of packages and findings
- what to do: the steps that clear the blocking findings, or the findings to review when nothing
  blocks. An attack comes first. Then come the upgrades of each manifest, with each version in use and
  the version to take, and then the fix of each other cause. A version that the data does not mark as
  fixed is the latest version. The help and the link of each policy rule that blocks come last
- a table of the blocking findings, with the advisory or the control, the place, the reach and the
  rules that block. Each advisory has a row of its own
- a table of the findings to review: the attacks and the critical and high findings that do not block
- the other findings in a collapsed list for each control, with a link to the docs of the control
- the command that shows the full report

A table and an upgrade step show at most 50 rows, so the summary stays far below the limit of 1 MiB.
The report file has each finding.

## Forks

The token of a pull request from a fork cannot write a comment. For a public repository, vet posts
the comment through the SafeDep comment proxy. The proxy posts it as the SafeDep app, and the footer
says so. vet sends the proxy the comment body, the repository, the pull request number, a tag and the
token of the run.

For a private repository, vet posts no comment from a fork run. The step summary and the job log have
the report. `comment-proxy: false` turns off the proxy for a public repository.

## SafeDep Cloud

With no credentials, vet uses the community endpoints of SafeDep, which have a rate limit. To use the
API endpoints of your SafeDep Cloud tenant, set the `tenant-id` input and give the job the permission
`id-token: write`. The job needs no API key.

```yaml
    permissions:
      contents: read
      pull-requests: write
      id-token: write
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          persist-credentials: false
      - uses: safedep/vet@<commit SHA> # <release tag>
        with:
          tenant-id: acme.safedep.io
```

vet gets an OIDC ID token for the job from GitHub, and exchanges it with SafeDep Cloud for a
short-lived workload credential. vet revokes the credential when the scan ends. A tenant admin must
first link the GitHub organization to the tenant and add a workload trust rule for the repository.

GitHub gives no ID token to a pull request from a fork. The action then warns, and vet uses the
community endpoints. A job with no `id-token: write` permission that is not a fork pull request
fails, and the message names the permission.

When SafeDep Cloud refuses the exchange, the scan continues with no SafeDep Cloud data. A
`workload_exchange_failed` diagnostic gives the reason. `--strict` turns the diagnostic into exit 3.
`vet doctor` runs the exchange too, and its `credentials.exchange` check gives the reason.

To use an API key, set `api-key` with `tenant-id`. The API key takes precedence over the ID token.
The action hides the key in the log. `api-key` with no `tenant-id` fails the step.

```yaml
      - uses: safedep/vet@<commit SHA> # <release tag>
        with:
          tenant-id: acme.safedep.io
          api-key: ${{ secrets.SAFEDEP_API_KEY }}
```

The action gives the credentials to vet only. Later steps of the job do not get them.

`cloud: true` sends the report of the scan to SafeDep Cloud with these credentials
(`vet scan --report cloud`). The job log prints the URL of the scan. A failed upload is a warning,
and the gate sets the exit code. When the vet config sets `plugins.cloud.options.required: true`, a
failed upload fails the job. vet stops before the scan with exit code 2 when it has no credentials,
or when it cannot name the project of the scan, such as in a checkout with no git remote.

The `cloud` input does not change `args`. If `args` already holds `--report cloud`, remove it when
you set `cloud: true`. vet refuses a report format that it gets twice, and stops before the scan.

Set `tenant-id` to choose the tenant. With no `tenant-id`, vet uses a credential that the runner
already has, such as the `SAFEDEP_API_KEY` and `SAFEDEP_TENANT_ID` environment variables or a vet
login. vet then sends the report to the tenant of that credential.

GitHub gives a pull request from a fork no ID token and no secrets, so a fork run sends nothing. A
fork job that gets a credential, such as a `pull_request_target` workflow with the `api-key` input,
sends the report. A `pull_request` run from a fork gets no ID token. With `tenant-id` and no
`api-key`, that run sends nothing, even with a `SAFEDEP_API_KEY` environment variable. When neither `api-key` nor `tenant-id` is set, the
action looks only at the `SAFEDEP_API_KEY` environment variable in a fork run. It does not send with a
vet login that the runner holds.

`auto` and `false` send nothing in this release. A later release makes `auto` send the report.

```yaml
      - uses: safedep/vet@<commit SHA> # <release tag>
        with:
          tenant-id: acme.safedep.io
          cloud: true
```

Under a workload credential, `vet endpoint audit` names the endpoint `gh:` and the repository, as
SafeDep Cloud requires. vet does not use `plugins.cloud-inventory.options.endpoint_id` or
`SAFEDEP_ENDPOINT_ID` then.

vet sends the exchange to `api.safedep.io`, even when the config key `cloud.endpoints.api` points
to another server. On a runner with a shared managed file, the exchange goes to `cloud.endpoint_url`
from that file. See [vet auth status](cmd/auth-status.md) for the variable that changes the exchange
address.

## How the action picks vet

The action code stays at the commit that you pin. The vet binary moves to the newest v2 release:

- `version: auto` follows the release channel of SafeDep vet: the pre-releases during the alpha, and
  the stable releases after it.
- `latest` takes the newest stable v2 release, and `latest-prerelease` the newest v2 release.
- An exact version, such as `2.1.0`, takes that release, with no release cooldown.

The action takes only an immutable v2 release that is older than the release cooldown. The age counts from
the latest of the publish time, the update time of each asset and the time of the build
attestation. A change to an old release makes it young again. Nothing in the vet repository can
shorten the release cooldown. Only your workflow file can, with `version` or `release-cooldown`.

The action checks the SHA-256 sum of the archive and its build attestation. The attestation must come
from the release workflow of vet v2 on a GitHub-hosted runner. A failed check fails the job, and the
action does not fall back to an older release.

When no release passes the release cooldown, the job fails and names the newest release and its
age. For an urgent fix, SafeDep publishes a security advisory that names the version to pin until
the fix passes the release cooldown.

The action needs `bash`, `gh`, `jq`, and `sha256sum` or `shasum`. On Linux and macOS it also needs
`tar`. On Windows it extracts vet with PowerShell in the bash of Git for Windows. The GitHub-hosted
Linux, macOS and Windows runners have each of them.

## Push and schedule

On `push` and `schedule`, the action scans the full checkout and posts no comment. A weekly schedule
finds malware that SafeDep Threat Intel learns about after a merge:

```yaml
on:
  pull_request:
  push:
    branches: [main]
  schedule:
    - cron: "17 4 * * 1"
```

Add `push` on the default branch too. A worm such as PolinRider runs on an infected developer
machine. It amends the last commit of the developer and force-pushes it, so no pull request shows
the change. The push run scans the full checkout, and the attacks gate fails on the hidden code.

## SARIF

`sarif: true` uploads the findings to GitHub code scanning. The job needs `security-events: write`. A
private repository needs GitHub Advanced Security for code scanning. A failed upload prints a warning
and does not fail the job.

The upload uses the category `vet`. A scan with skipped checks, as with `plugins.insights.enabled:
false` or `--preset cbom`, writes its own category in the SARIF log, as `vet/skipped-insights/`.
The category names the checks that did not run. So its upload does not close the alerts of the full
scan.

## Badge

```markdown
[![vet](https://github.com/OWNER/REPO/actions/workflows/vet.yml/badge.svg)](https://github.com/OWNER/REPO/actions/workflows/vet.yml)
```
