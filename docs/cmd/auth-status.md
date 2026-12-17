# vet auth status

Show the credentials that vet uses.

## Synopsis

```text
vet auth status [--insecure-keychain-fallback] [--profile NAME] [-o table|plain|json|jsonl]
```

## Description

`vet auth status` shows the profile and where vet found it, the API key and its tenant, and the
cloud access (the control plane token), with the source of each one. With no API key and no workload
identity, vet uses the community endpoints, which have a rate limit. vet reads `SAFEDEP_API_KEY` and
`SAFEDEP_TENANT_ID` first, then the keychain profile. `cloud.key_storage` in the user cloud file says
whether the profile is in the OS keychain or in the shared plaintext key file. See
[where vet keeps the key](auth-login.md#where-vet-keeps-the-key).

In a CI job with a workload identity, such as a GitHub Actions job with the permission
`id-token: write`, `SAFEDEP_TENANT_ID` with no `SAFEDEP_API_KEY` selects the workload identity. The
source of the API key is then `workload identity`. `vet auth status` makes no exchange. A scan
exchanges the ID token of the job for a workload credential. The vet GitHub Action sets these
variables from its `tenant-id` and `api-key` inputs. See
[the vet GitHub Action](../github-action.md#safedep-cloud).

Without a shared managed file, vet sends the exchange to `api.safedep.io`, even when
`cloud.endpoints.api` points to another server. To send it to that server, set
`SAFEDEP_CLOUD_DATA_ADDR` to its host and port, for example `api.example.com:443`.

If IT installed a shared managed file (`/etc/safedep/cloud.yml` on Linux), vet sends all
authenticated calls to one address: `cloud.endpoint_url` from that file, or `api.safedep.io:443` if
the key is not set. This covers the exchange, package lookups, the inventory sync and the tenant
policy, in scans and in `vet doctor`. vet ignores `cloud.endpoints.api`, `VET_CLOUD_ENDPOINTS_API`
and `SAFEDEP_CLOUD_DATA_ADDR` in this case, so a run uses one host and one credential. Runs without
credentials still send package lookups to `cloud.endpoints.community`.

If `cloud.endpoint_url` is not an `https` URL, the managed file is invalid. vet then uses the user
settings, and `vet endpoint audit` warns about the file and sends no inventory. If the URL has no
host, a scan stops with exit code 2 and the error `credentials_endpoint_url_invalid`, which names the
file and the key. `vet doctor` reports it as a failed check and exits with 1. See
[vet endpoint audit](endpoint-audit.md).

vet prints no secret. The table shows the last 4 characters of the API key. The JSON output shows no
part of it.

An API key with no tenant, or a tenant with no API key and no workload identity, is a half
credential. vet exits 2 and names the missing value, as `vet scan` does. A user cloud file that vet
cannot read also exits 2, and the error names the file. With the API key in the environment, vet
shows the credentials and warns about the file. With `cloud.key_storage: file`, a plaintext key file
that vet cannot read exits 2 with the code `credentials_key_file_invalid`.

## Examples

```text
vet auth status
vet --profile work auth status -o json
```

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | vet showed the credentials, or that there are none. |
| 2 | Only part of the credentials is set, the user cloud file or the plaintext key file is invalid, `cloud.endpoint_url` in the shared managed file has no host, or a flag is invalid. |
| 3 | vet could not read the keychain. |
