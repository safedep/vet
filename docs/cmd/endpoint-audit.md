# vet endpoint audit

Audit the tools on this machine.

## Synopsis

```text
vet endpoint audit [--all-users] [--projects DIR]... [--packages declared|installed|all] [--preset inventory]
                   [--fail-on SEVERITY|attacks] [--policy FILE] [--report FORMAT=PATH]...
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
| Installed packages of the machine (see the table below) | One `endpoint` manifest for each folder, with the path of the folder. Every package control checks the packages. |
| Agent and editor config files (`.vscode/tasks.json`, `.claude/settings.json`, MCP configs, the user tasks and settings of each editor) | Manifests that the agent configuration controls read. |
| The entry scripts of the global npm (`npm/lib/cli.js`, `npm/lib/cli/entry.js`, `npm/bin/npm-cli.js`, `npm/bin/npx-cli.js`) in each global npm folder of the table below, on the volume of the home directory. With `--all-users`, vet uses the volume of the home directories that it lists: on Windows, the volume of `%SystemDrive%\Users`, also when the profile of the user that runs vet is on another volume | Manifests that the hidden-code controls read. A changed entry script runs at each npm command. On Windows, a global npm folder on another volume, such as an `NPM_CONFIG_PREFIX` on `D:` with the home on `C:`, gives an `endpoint_other_volume` diagnostic, and vet does not check its entry scripts. |
| With `--projects DIR`, the agent and editor configs, build configs, fonts and images, and scripts of the repositories under `DIR` | Manifests that the agent configuration and hidden-code controls read. |
| With `--projects DIR --packages`, the lockfiles and manifests, or the installed packages, of the repositories under `DIR` | Manifests of kind `lockfile`, `manifest` or `installed`, with the path of the file in the repository. |

vet reads the installed packages of the machine in each audit, whatever `--packages` says. vet runs
no command to find a folder. It reads each folder with the extractors of `vet scan --packages
installed`. A folder of Python distributions or of gems gives one manifest with the path of the
folder. Each binary of a folder of Go or Rust binaries gives its own manifest with the path of the
binary, so a finding names the binary. `endpoint.machine_packages: false` turns the packages of
these folders off. vet still checks the npm entry scripts of each global npm folder. The project
walk then does not leave these folders out, so `--projects ~ --packages installed` reads their
packages as installed packages of the project folder.

| Folder | Manifest | Where vet looks |
| --- | --- | --- |
| Global npm | `endpoint/npm-global` | `~/.npm-global`, nvm, volta, fnm, asdf, mise, the Windows npm prefix (`AppData/Roaming/npm`), the `prefix` key of `~/.npmrc`, `NPM_CONFIG_PREFIX`, and the install of each `node` and `npm` command on `PATH`: `PREFIX/bin/node` gives `PREFIX/lib/node_modules`, and on Windows `PREFIX\node.exe` gives `PREFIX\node_modules`. vet follows a link to the install. It reads only an absolute `PATH` folder, and skips a relative one such as `bin`. It skips a `PATH` folder in `node_modules`, such as the `node_modules/.bin` that npm puts on `PATH` for a script, and a command with another layout. |
| pip `--user`, and the Python that a Windows user installs | `endpoint/pip-user` | Linux `~/.local/lib/python*/site-packages`, macOS `~/Library/Python/*/lib/python/site-packages`, Windows `%APPDATA%\Python\Python*\site-packages` and `%LOCALAPPDATA%\Programs\Python\Python3*\Lib\site-packages` |
| pipx | `endpoint/pipx` | `~/.local/share/pipx/venvs`, `~/.local/pipx/venvs`, macOS `~/Library/Application Support/pipx/venvs`, Windows `~\pipx\venvs`, `~\.local\pipx\venvs` and `%LOCALAPPDATA%\pipx\pipx\venvs`, and `PIPX_HOME` |
| uv tools | `endpoint/uv-tool` | `~/.local/share/uv/tools`, Windows `%APPDATA%\uv\tools`, and `UV_TOOL_DIR` |
| Go binaries | `endpoint/go-bin` | `~/go/bin`, `GOBIN` and the `bin` folder of each `GOPATH` entry |
| Rust binaries built with cargo-auditable | `endpoint/cargo-bin` | `~/.cargo/bin` and `CARGO_HOME/bin` |
| User gems (the `.gem` files of the gem cache) | `endpoint/gem-user` | `~/.gem/ruby/*`, `~/.local/share/gem/ruby/*` and `GEM_HOME` |
| With `--all-users`, machine-wide npm | `endpoint/npm-global` | `/usr/local/lib/node_modules`, `/usr/lib/node_modules`, `/opt/homebrew/lib/node_modules`, Windows `%ProgramFiles%\nodejs\node_modules` |
| With `--all-users`, machine-wide pip | `endpoint/pip-system` | Linux `/usr/local/lib/python3*/site-packages` and `dist-packages`, macOS `/usr/local/lib/python3*/site-packages`, `/Library/Python/*/site-packages` and `/opt/homebrew/lib/python3*/site-packages`, Windows `%ProgramFiles%\Python3*\Lib\site-packages` |
| With `--all-users`, machine-wide gems | `endpoint/gem-system` | Linux `/var/lib/gems/*`, macOS `/opt/homebrew/lib/ruby/gems/*` |

The variables of the process apply to the user that runs vet. With `--all-users`, a folder that a
variable of the process or a command on `PATH` names in the home of another user goes through the
fence of that home, as the folders of the home do. With `--all-users`, vet reads the folders of each
home directory. In the `.npmrc` of another user, `${HOME}`, `${USERPROFILE}` and, on Windows,
`${APPDATA}` name the folders of that user, and a prefix with another variable gives no folder. vet
reads a folder of another user only when its real path is in the home directory of that user or is a
machine-wide npm folder, so a link or a prefix cannot make root read a folder of another user. vet
reads each file of a folder in the home of another user, the `.npmrc` of the user, each file of the
home that the inventory scanners read, such as an MCP config, an agent skill, an IDE extension
manifest or a Neovim plugin, and each file of the home that the engine and the controls read, such
as an npm entry script or `.vscode/tasks.json`, through the home directory of the user: a link that
stays in the home works, and a link out of it gives nothing, also when the user makes the link after
vet found the file. The fence also applies when `--projects` names a folder of the home by a link
from outside it. A file that the engine reads and that the fence refuses gives an `extract_failed`
diagnostic, and the audit reads the other files. An `.npmrc` of another user that the fence refuses
gives no prefix and a log warning, not a diagnostic. A machine-wide npm folder that the `.npmrc` or
a link of another user names is not in the home. vet reads it by its real path. Root does not always
own a machine-wide npm folder: on Intel macOS, Homebrew gives `/usr/local/lib` to a user. With
`--all-users`, vet reads a machine-wide npm folder of the table above, and each global npm folder in
one, with no fence when only root can change it: root owns the folder and each folder above it, up
to `/`, and none of them has a group or world write bit. A link of root out of such a folder works,
as the link of Debian from `/usr/lib/node_modules/npm` to `/usr/share/nodejs/npm`. vet reads each
other machine-wide npm folder through a fence of the folder. vet opens the deepest folder above it
that only root can change, and then each folder down to the npm folder, and refuses a link on the
way. vet follows each link and each `..` of the path in order, as the kernel does, when it checks
who can change a folder. A machine-wide npm folder keeps this rule also when a link puts it in the
home of a user. So a user who swaps the folder, or a folder above it, for a link gets nothing read,
also after vet found the folder. The fence covers the packages and the npm entry scripts of the
folder: a link that stays in the folder works, and a link out of it gives nothing. A package of
`npm link` links out of the folder, so it gives no package and a log warning, and the audit reads
the other packages. Windows has no owner uid that vet checks, so on Windows vet reads each
machine-wide npm folder through a fence of its real path. An audit without `--all-users` reads a
machine-wide npm folder that `PATH` names as a folder of the user that runs vet. Known gap: vet
reads the machine-wide pip and gem folders with no fence. The folders of the user that runs vet
follow each link. vet reads an `.npmrc` or a `package.json` only when it is a regular file of at
most 1 MiB, and gives an extractor only a regular file. The inventory scanners read a file of
another user only when it is a regular file of at most 32 MiB, so a large file of a user cannot fill
the memory of root. A folder name with a glob character, such as `a[b]`, is a plain name.

vet does not read the Python and Ruby folders of the OS package manager, such as
`/usr/lib/python3/dist-packages`: they hold the packages of the distribution. Known gaps: vet does
not read the cargo install list (`~/.cargo/.crates2.json`), so a Rust binary that cargo-auditable
did not build gives no package. vet does not read the global packages of pnpm, yarn and bun.

vet reads the config and the MCP servers of these coding agents: Claude Code, Cursor, Windsurf,
Antigravity, VS Code, Codex, Gemini CLI, GitHub Copilot CLI, OpenCode, Qwen Code, Amp, Augment Code,
Kiro, Amazon Q Developer, Junie, Goose, Continue, Zed, Cline and Roo Code. It finds the CLI of an
agent on `PATH` and runs it with `--version` to confirm it. The `PATH` belongs to the user that runs
vet, so with `--all-users` vet runs no CLI for the home of another user, and that home gets no CLI
record.

A config file can stay after a user removes the agent. So the record of each coding agent has
`agent.evidence`, the sorted list of what vet found: `config`, `binary` (a confirmed CLI on `PATH`),
`extension` (an IDE extension of the agent) and `app_bundle` (a documented install location, such as
`/Applications/Zed.app`). `agent.installed` is `true` when the list holds more than `config`.

The table counts the tools by kind and lists each one, with its client and its path. It shows
10 rows. `vet report show --all` lists every tool.

vet reads the home directory of the current user. `--all-users` reads the home directory of every
user and the machine-wide packages of the table above. It needs root: run it with `sudo`. Under
sudo, vet keeps its state in the directories of root.

`--projects DIR` also checks the repositories under `DIR`. Repeat it for more folders. A worm such
as PolinRider adds its loader to the build configs of each repository on an infected machine, and
the audit finds each one. vet skips `node_modules`, `.git` and other folders that hold no file of
the project, and it does not read the source files. It checks at most 100,000 files of each folder.
A relative path is read from the current folder. A path that does not exist, or that is not a
folder, exits 2.

`--packages` also reads the packages of the repositories under each `--projects` folder. The
`endpoint.packages` config key sets it for every audit. `scan.packages` does not change an audit.
The values select the kinds of package that `vet scan --packages` selects, with a shorter walk of
the install folders (see below):

| Value | vet also reads |
| --- | --- |
| Not set (the default) | Nothing. vet reads only the files of the controls, as above. A `package.json` gives no package. |
| `declared` | The lockfiles and the manifests. A `package.json`, `Cargo.toml` or `pyproject.toml` gives no package when a lockfile is in its folder or in a parent folder. vet looks for the lockfile up to the root of the Git repository of the manifest, and not above it. |
| `installed` | The packages on disk: `node_modules`, Python `site-packages` and `dist-packages` (also in `.venv` and `venv`), Go binaries, installed gems and Rust binaries built with cargo-auditable. |
| `all` | Both. The `installed-not-locked` control reports a package in `node_modules` that the npm lockfile of its repository does not list. |

Each package keeps the path of its file in the repository, so the findings group by repository. In
`node_modules`, vet enters only the folders that can hold a package: each package, scope, nested
`node_modules` and the pnpm store. It does not read a `node_modules` inside another folder of a
package, and it does not read a binary inside a package, such as
`node_modules/@esbuild/linux-x64/bin/esbuild`. `vet scan --packages installed` reads both. npm
installs a workspace as a link in `node_modules`, such as `node_modules/local` to
`../packages/local`. vet reads the `package.json` of such a link once, at its install path, and does
not enter the folder. The walk reads the `node_modules` of a workspace in the project at its own
path. A linked scope folder, such as `node_modules/@acme`, gives each package in it. vet adds no
record for a link whose target the audit reads at its own path: a package that the walk reads in a
`node_modules` folder of the `--projects` folder, such as a package of the pnpm store, or a package
at the top of a global npm folder that the audit reads, also in a scope. Each other link gives one
record at its install path: a link to a `node_modules` folder out of the `--projects` folder, such
as the global virtual store of pnpm, or a link to a package that the audit does not read, such as a
package in `pkg/dist/node_modules` or in the `node_modules` of a global package. Without
`--packages installed` or `all`, vet follows no package link. With `--all-users`, the walk does not
follow a package link or a config folder link of another user out of the home of the user. In
`site-packages`, vet enters only the metadata folders of each distribution. vet reads no package
file in a package cache (`go/pkg/mod`, `.cache`, `.cargo/registry`, `.m2/repository`,
`.gradle/caches`, `.npm`, `.pnpm-store`, `Library/Caches`). The Go module cache is also a package
cache at the path of `GOMODCACHE`, or at `pkg/mod` in the first `GOPATH` folder when `GOMODCACHE` is
not set. vet reads these variables and runs no `go` command. vet reads no package file in a machine
package folder, which the audit reads already, as with `--projects ~`, or when `--projects` names
that folder. The controls still read their files in a package cache, such as a `package.json`, but
such a file gives no package. The package files have their own cap of 100,000 files for each folder,
so they never take the place of a file of the controls. A folder over the cap gives an
`endpoint_package_cap` diagnostic in the report, and vet does not enter another install folder of
it.

`--preset inventory` applies a set of config keys as one layer, as `vet scan --preset` does. It
sets `endpoint.packages: all`, so the audit reads every package of the repositories. `--packages`, a
config file (the user file or the managed file) or the environment can set another value. The preset
makes no call to SafeDep for package data, unless a config file, the environment or a flag turns a
lookup on again, such as `plugins.insights.enabled: true`. The inventory sync stays on, and so do
the local controls. With `plugins.tenant-policy.enabled: true` and a workload identity, vet
exchanges the ID token of the job for a workload credential, as in `vet scan --preset cbom`. vet
does not fetch the tenant policy from SafeDep Cloud yet.

| Key | Value |
| --- | --- |
| `endpoint.packages` | `all` |
| `plugins.insights.enabled` | `false` |
| `plugins.malysis.enabled` | `false` |

The report header names the preset in `header.scan.preset`, and stderr names the checks that the
preset skipped. The preset `cbom` of `vet scan` does not apply to an audit. An audit with it exits 2
and names the presets of the audit.

The target key is `endpoint:<hostname>`. `vet report show`, `vet report list` and
`vet report diff` work on the audits of the machine as on the scans of a project. The gate,
the policy, the reports and the state flags work as in `vet scan`.

vet keeps the inventory in the local report. With credentials (`vet auth login`, the shared key of
the SafeDep tools, or `SAFEDEP_API_KEY` and `SAFEDEP_TENANT_ID`), vet also sends the inventory to
SafeDep Cloud. vet finds the shared key in the OS keychain, or in the shared plaintext key file when
the user cloud file says `cloud.key_storage: file`. See
[where vet keeps the key](auth-login.md#where-vet-keeps-the-key). Each
item names the user whose home directory holds it. An MCP server record holds the names of its
variables and headers, never their values.

- `plugins.cloud-inventory.enabled: false` turns the sync off.
- The SafeDep cloud config of the machine can also turn the sync off. dry reads it, as for every
  SafeDep tool: the shared managed file that IT installs (`/etc/safedep/cloud.yml` on Linux), else
  the user cloud file. Each of these keys turns the sync off, also with
  `plugins.cloud-inventory.enabled: true`:

  | Key | Effect |
  | --- | --- |
  | `cloud.enabled: false` | Turns off the cloud link of every SafeDep tool. |
  | `tools.vet.cloud: false` | Turns off the cloud link of vet. |
  | `use_cases.inventory.enabled: false` | Turns off the inventory sync of every SafeDep tool. |

  vet then prints one line that names the file and the key, and sends no inventory event. A key
  in a user cloud file with no `cloud.tenant` also counts. A cloud config that is not valid turns
  the sync off too, and the line quotes the error. With no cloud config, the sync works as before.
  The key turns off only the inventory sync. The package lookups and the tenant policy fetch stay on.
  When the run needs no other call to SafeDep Cloud, vet makes no workload identity exchange.
- The cloud config file wins over the login. When the file names a `cloud.tenant` that is not the
  tenant of the login, the audit completes and prints its report. vet sends no inventory event, and
  prints one warning that names the file, the tenant of the file and the tenant of the login. Log in
  to the tenant of the file to send the inventory. With no login, the audit prints the hint of an
  anonymous run.
- When a shared managed file links the machine, every call of a run with credentials goes to one
  address: the `cloud.endpoint_url` of the file, else `api.safedep.io:443`. That is the workload
  identity exchange, the package lookups, the inventory sync and the tenant policy fetch. vet then
  ignores `cloud.endpoints.api`, `VET_CLOUD_ENDPOINTS_API` and `SAFEDEP_CLOUD_DATA_ADDR`, also when
  the vet managed config locks `cloud.endpoints.api`. So a run uses one host and one credential. A
  run with no credentials sends its package lookups to `cloud.endpoints.community` with no
  credential.
- A `cloud.endpoint_url` that is not an `https` URL makes the file not valid. The audit warns about
  the file, sends no inventory, and uses the user settings for the other calls. A file that loads
  but whose `cloud.endpoint_url` has no host stops vet with exit code 2 and the error
  `credentials_endpoint_url_invalid`. The error names the file and the key.
- With a user cloud file, or with no cloud config, `cloud.endpoints.api` sets the API of the package
  lookups and of the sync, and `SAFEDEP_CLOUD_DATA_ADDR` sets the API of the exchange, as before. A
  shared managed file that is not valid turns the sync off, and the other calls use these settings.
- When the SafeDep plan of the tenant does not include the endpoint inventory, SafeDep Cloud
  refuses the sync. vet drops the events that wait in the log, so that the log does not grow, and
  the report gets an `inventory_sync_unavailable` diagnostic that names the plan. vet also clears
  the sent set of the endpoint, so the first audit after the owner adds the endpoint inventory sends
  each package version again.
- vet also sends each package version that the audit finds as a package sighting: the packages
  of the machine package folders, and with `--projects` the packages that `--packages` selects.
  One sighting holds the version, its places on the machine (at most 100, with the total count)
  and the account that runs the audit. A place is the path of the manifest or the folder, its kind,
  the extractor, the scope, the user of the home that holds it, and, for a lockfile, a manifest or
  an SBOM, the relation and the dependency group. An IDE extension stays an inventory item.
- vet keeps a sent set beside the log, `inventory-sent-<key>.db`. It holds each version that vet
  wrote to the log for the endpoint and the account, with the digest of its places. An audit sends
  a version that the sent set does not hold, a version whose places changed, and once each 23 to
  30 days a version that it still finds, so that SafeDep Cloud keeps it as held. vet sends nothing
  for a version that left the machine. SafeDep Cloud counts a version as held for 35 days after
  its latest sighting. A run with no sent set, such as `--ephemeral`, a new machine or a CI
  runner, sends each version.
- An audit with `--ephemeral` waits up to 5 minutes for SafeDep Cloud, because vet removes the log
  at the end of the run. The `inventory_sync_unavailable` diagnostic names the events that vet did
  not send.
- vet names the endpoint as every SafeDep tool does, so that the tools of one machine show as one
  endpoint. vet takes the first of these that gives an id:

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
vet endpoint audit --projects ~/code --packages installed
vet endpoint audit --projects ~/code --preset inventory
sudo vet endpoint audit --all-users --report sarif=endpoint.sarif
```

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The audit completed, and the gate passed or no gate was set. |
| 1 | The gate failed. |
| 2 | A flag is not valid, `--all-users` runs without root, a `--projects` path is not a folder, `--preset` names a preset of another command, or the credentials are not valid: a half credential, a user cloud file that vet cannot read, or a key file that vet cannot read. |
| 3 | A runtime error. |
| 130 | A signal stopped the audit. It continues on the next run. |
