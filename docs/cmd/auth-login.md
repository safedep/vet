# vet auth login

Save a SafeDep API key and its tenant in the keychain profile.

## Synopsis

```text
vet auth login [--api-key-stdin] [--tenant DOMAIN] [--insecure-keychain-fallback] [--profile NAME]
```

## Description

vet works with no credentials, on the community endpoints. With an API key, vet uses the API
endpoints of your tenant.

`vet auth login` asks for the API key and the tenant domain, and saves them in the OS keychain under
the profile. `--api-key-stdin` reads the key from stdin and `--tenant` gives the tenant, for a
script. In agent mode, with `--no-input` or with no terminal, vet cannot ask: pass both flags, or the
command exits 2 and names the flag.

pmg and the safedep cli read the same keychain profiles. A login on the `default` profile signs in
all three tools.

| Key or flag | Effect |
| --- | --- |
| `--profile NAME`, `cloud.profile` | The keychain profile. `SAFEDEP_PROFILE` sets it when no flag or key does. |
| `--insecure-keychain-fallback`, `cloud.insecure_keychain_fallback` | Use the plaintext file of the SafeDep CLI when the machine has no OS keychain. |
| `cloud.keychain_file` | Keep the credentials in this plaintext file and never use the OS keychain. For tests and CI. |

### Where vet keeps the key

`cloud.key_storage` in the user cloud file says where the shared key of the SafeDep tools is. vet
reads it, so that every SafeDep tool reads and writes the key in one place:

| OS | User cloud file |
| --- | --- |
| Linux | `$XDG_CONFIG_HOME/safedep/cloud.yml`, default `~/.config/safedep/cloud.yml` |
| macOS | `~/Library/Application Support/safedep/cloud.yml` |
| Windows | `%APPDATA%\safedep\cloud.yml` |

| Setting | Where vet keeps the key |
| --- | --- |
| `cloud.keychain_file` is set | In that file. vet does not read the user cloud file. |
| `cloud.key_storage: file` | Only in the plaintext file of the SafeDep CLI. `cloud.insecure_keychain_fallback` has no effect. |
| `cloud.key_storage: keychain`, or no user cloud file | In the OS keychain. With `cloud.insecure_keychain_fallback`, vet uses the plaintext file when the machine has no OS keychain. Otherwise vet never reads the plaintext file. |

The plaintext file is `$XDG_STATE_HOME/safedep/creds.json`, default `~/.local/state/safedep/creds.json`,
and `%LOCALAPPDATA%\safedep\creds.json` on Windows.

A user cloud file that vet cannot read, or a `cloud.key_storage` other than `keychain` or `file`, is
an error: the command exits 2 with the code `credentials_user_cloud_file_invalid` and names the file.
The error quotes no line of the file. Fix `cloud.key_storage` or remove the file. A newer SafeDep CLI
can write a value that this vet does not know. Each scan then stops until you update vet or set
`SAFEDEP_API_KEY` and `SAFEDEP_TENANT_ID`, which do not need the file.

With `cloud.key_storage: file`, a plaintext file that vet cannot read or that does not parse is also
an error. A scan, `vet endpoint audit` and `vet auth status` exit 2 with the code
`credentials_key_file_invalid`. `vet auth login` and `vet auth logout` exit 3 and show the error of
the file. Remove the file, then run `vet auth login` again. A missing file or a profile with no key
means no credentials.

vet takes no token login yet. The safedep cli signs in to the control plane.

## Examples

```text
vet auth login
printf '%s\n' "$KEY" | vet auth login --api-key-stdin --tenant acme.safedep.io
vet --profile work auth login
```

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | vet saved the credentials. |
| 2 | A flag is not valid, vet cannot ask for a value, or vet cannot read the user cloud file. |
| 3 | vet could not open or write the keychain. |
