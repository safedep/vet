# vet endpoint audit

Audit the tools on this machine.

## Synopsis

```text
vet endpoint audit [--all-users] [--projects DIR]... [--fail-on SEVERITY|attacks] [--policy FILE] [--report FORMAT=PATH]...
                   [--strict] [--resume | --fresh] [--no-cache] [--cooldown-days N]
                   [--ephemeral] [--state-dir DIR] [--cache-dir DIR] [-o FORMAT]
```

## Description

`vet endpoint audit` checks the machine that it runs on. `vet scan` checks a project and never
reads the home directory.

| What vet finds | How the report holds it |
| --- | --- |
| AI tools, coding agents, MCP servers, agent skills, Neovim plugins | Inventory records. An MCP server record holds the names of its environment variables and headers, never their values. |
| VS Code, Cursor, Windsurf, Antigravity and VSCodium extensions, and the extensions of the VS Code and Cursor servers (`~/.vscode-server`, `~/.cursor-server`) on WSL, over Remote SSH and in a dev container | Packages of the `vscode` or `openvsx` ecosystem. The malware control checks them. |
| Global npm packages (`~/.npm-global`, nvm, volta, fnm, asdf, mise, the Windows npm prefix) | Packages of the `npm` ecosystem. Every package control checks them. |
| Agent and editor config files (`.vscode/tasks.json`, `.claude/settings.json`, MCP configs, the user tasks and settings of each editor) | Manifests that the agent configuration controls read. |
| The entry scripts of the global npm (`npm/lib/cli.js`, `npm/lib/cli/entry.js`, `npm/bin/npm-cli.js`, `npm/bin/npx-cli.js`) of the user, and of the machine with `--all-users` | Manifests that the hidden-code controls read. A changed entry script runs at each npm command. |
| With `--projects DIR`, the agent and editor configs, build configs, fonts and images, and scripts of the repositories under `DIR` | Manifests that the agent configuration and hidden-code controls read. |

vet reads the config and the MCP servers of these coding agents: Claude Code, Cursor, Windsurf,
Antigravity, VS Code, Codex, Gemini CLI, GitHub Copilot CLI, OpenCode, Qwen Code, Amp, Augment Code,
Kiro, Amazon Q Developer, Junie, Goose, Continue, Zed, Cline and Roo Code. It finds the CLI of an
agent on `PATH` and runs it with `--version` to confirm it.

A config file can stay after a user removes the agent. So the record of each coding agent has
`agent.evidence`, the sorted list of what vet found: `config`, `binary` (a confirmed CLI on `PATH`),
`extension` (an IDE extension of the agent) and `app_bundle` (a documented install location, such as
`/Applications/Zed.app`). `agent.installed` is `true` when the list holds more than `config`.

The table counts the tools by kind and lists each one, with its client and its path. It shows
10 rows. `vet report show --all` lists every tool.

vet reads the home directory of the current user. `--all-users` reads the home directory of every
user and the machine-wide global packages (`/usr/local/lib/node_modules` and others). It needs
root: run it with `sudo`. Under sudo, vet keeps its state in the directories of root.

`--projects DIR` also checks the repositories under `DIR`. Repeat it for more folders. A worm such
as PolinRider adds its loader to the build configs of each repository on an infected machine, and
the audit finds each one. vet skips `node_modules`, `.git` and other folders that hold no file of
the project, and it does not read the source files. It checks at most 100,000 files of each folder.
A relative path is read from the current folder. A path that does not exist, or that is not a
folder, exits 2.

The target key is `endpoint:<hostname>`. `vet report show`, `vet report list` and
`vet report diff` work on the audits of the machine as on the scans of a project. The gate,
the policy, the reports and the state flags work as in `vet scan`.

vet keeps the inventory in the local report. With credentials (`vet auth login`, the key that the
SafeDep CLI saved, or `SAFEDEP_API_KEY` and `SAFEDEP_TENANT_ID`), vet also sends the inventory to
SafeDep Cloud. vet finds the key of the SafeDep CLI in the OS keychain, or in its plaintext file when
the user cloud file says `cloud.key_storage: file`. See
[where vet keeps the key](auth-login.md#where-vet-keeps-the-key). Each
item names the user whose home directory holds it. An MCP server record holds the names of its
variables and headers, never their values.

- `plugins.cloud-inventory.enabled: false` turns the sync off.
- vet names the endpoint as pmg and the SafeDep CLI do, so that the tools of one machine show as
  one endpoint. vet takes the first of these that gives an id:

  | Step | Endpoint id |
  | --- | --- |
  | 1 | `plugins.cloud-inventory.options.endpoint_id` |
  | 2 | `SAFEDEP_ENDPOINT_ID`. An empty value is the same as no value. |
  | 3 | `cloud.endpoint_id` of the user cloud file `cloud.yml`. See [auth login](./auth-login.md) for its path. vet does not read it on a managed endpoint. |
  | 4 | `gh:<repository>` on a GitHub-hosted runner |
  | 5 | `k8s:<cluster>/<namespace>/<workload>` in a Kubernetes Pod, or `k8s:<namespace>/<workload>` with no `KUBE_CLUSTER_NAME` |
  | 6 | the host name and the machine id |

  Set `SAFEDEP_ENDPOINT_ID` once for every SafeDep tool, for example on a self-hosted runner whose
  machines share a cloned machine id. `cloud.endpoint_id` names the endpoint for every terminal and
  every scheduled audit of the user, also with no `SAFEDEP_ENDPOINT_ID` in their environment, such
  as in a container with no machine id. A value with white space, a control character or more than
  200 characters, in the variable or in the user cloud file, gives the
  `inventory_sync_unavailable` diagnostic, and vet does not fall back to the machine id.
- This order changes the endpoint id of some machines that sync with an API key or a keychain
  profile. Before, each of them sent the host name and the machine id.
  - A GitHub-hosted runner now sends `gh:<repository>`. Before, its machine id changed with each
    job. The jobs of one repository now show as one endpoint.
  - A Pod now sends a `k8s:` id when vet finds its namespace, from the service account of the Pod
    or from `KUBE_NAMESPACE`. The replicas of one workload now show as one endpoint, and so do the
    runners of one self-hosted runner set in Kubernetes.
  - Without `KUBE_WORKLOAD_KIND` or `KUBE_WORKLOAD_NAME`, vet derives the workload name from the
    Pod name. This can merge two workloads with no warning. For example, the Pods
    `scanner-2026-bcdfg` and `scanner-2027-cdfgh` of the DaemonSets `scanner-2026` and
    `scanner-2027` both get the id `k8s:jobs/scanner`. Set `KUBE_WORKLOAD_NAME` for each such
    workload, or set `KUBE_WORKLOAD_KIND=DaemonSet` for a DaemonSet.
  - A `k8s:` id with more than 200 characters gives the `inventory_sync_unavailable` diagnostic.
    Set a shorter id in `SAFEDEP_ENDPOINT_ID` for such a workload.

  Laptops, servers, self-hosted runners outside Kubernetes and runs under a workload credential
  keep their endpoint id. SafeDep Cloud keeps the endpoint records of the old ids. To keep the old
  name of an endpoint, set `endpoint_id` or `SAFEDEP_ENDPOINT_ID` to it. The machine id then comes
  from that name and not from the machine.
- Under the workload credential of a GitHub Actions job, vet names the endpoint `gh:` and the
  repository, because SafeDep Cloud accepts no other endpoint for the credential. vet then does
  not use `endpoint_id` or `SAFEDEP_ENDPOINT_ID`.
- When vet cannot reach SafeDep Cloud, the audit completes, and the report gets an
  `inventory_sync_unavailable` diagnostic. vet keeps the events that SafeDep Cloud did not
  confirm in a log in the state directory, and the next audit sends them. Each tenant has its
  own log, so vet never sends the events of one tenant with the credentials of another. Under a
  workload credential, and for an id from `SAFEDEP_ENDPOINT_ID`, `cloud.endpoint_id` of the user
  cloud file, a CI runner or a Kubernetes workload, each endpoint also has its own log. The log
  name comes from the id, so an id that moves between the variable and the user cloud file keeps
  its log. The events of one run then never go out with the endpoint of another run. An audit
  sends only the log of its own id source. When you move an id from `SAFEDEP_ENDPOINT_ID` to the
  `endpoint_id` option, the events that wait in the log of the variable stay there. Run one audit with the variable set and with access to SafeDep Cloud
  before you move the id.

## Examples

```text
vet endpoint audit
vet endpoint audit --fail-on high -o json
vet endpoint audit --projects ~/code --fail-on attacks
sudo vet endpoint audit --all-users --report sarif=endpoint.sarif
```

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The audit completed, and the gate passed or no gate was set. |
| 1 | The gate failed. |
| 2 | A flag is not valid, `--all-users` runs without root, a `--projects` path is not a folder, or the credentials are not valid: a half credential, a user cloud file that vet cannot read, or a key file that vet cannot read. |
| 3 | A runtime error. |
| 130 | A signal stopped the audit. It continues on the next run. |
