# vet auth logout

Delete the credentials of the keychain profile.

## Synopsis

```text
vet auth logout [--insecure-keychain-fallback] [--profile NAME]
```

## Description

`vet auth logout` deletes the API key, the tenant and the token of the profile. pmg and the safedep
cli read the same profile, so they sign out too. vet tells you which tools share the profile.

`SAFEDEP_API_KEY` and `SAFEDEP_TENANT_ID` still apply after a logout. vet warns when
`SAFEDEP_API_KEY` is set.

vet deletes the profile in the OS keychain or in the plaintext file of the SafeDep CLI, as
`cloud.key_storage` in the user cloud file says. See
[where vet keeps the key](auth-login.md#where-vet-keeps-the-key).

## Examples

```text
vet auth logout
vet --profile work auth logout
```

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | vet deleted the credentials. |
| 2 | vet cannot read the user cloud file. |
| 3 | vet could not open or write the keychain. |
