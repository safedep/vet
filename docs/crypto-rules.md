# Crypto rules

A crypto rule judges a crypto use: an algorithm with its parameter, hash, mode, padding and
operation. A crypto profile is a named set of crypto rules. vet judges the crypto uses of a scan only
when the config names a crypto profile in `plugins.crypto.options.profile`. With no profile, vet
judges nothing, and the report keeps the crypto assets with no status.

The rules are data in `internal/crypto/rules`. Each rule cites the primary page that states it.
The report names the rules version in `header.scan.crypto.rules_version`.

## Statuses

| Status | Meaning |
| --- | --- |
| `broken` | A classical attack weakens the use today, or NIST disallows it. |
| `not-approved` | The profile does not approve the use, as P-256 under `nsa-2026-12`. |
| `quantum-vulnerable` | A quantum computer can break the use. NIST IR 8547 deprecates it after 2030 and disallows it after 2035. |
| `acceptable` | A rule of the profile accepts the use. |
| `unknown` | No rule of the profile matches the use. |

## How vet judges a use

- Every rule of the profile that matches applies. The most severe status wins, in the order of the
  table above.
- The rule of a verdict is the first rule with the winning status, in the order of the profile. Its
  fix is the fix for the operation of the use, else its default fix.
- The dates are the earliest dates of the rules that match.
- A condition on the parameter does not hold when vet does not know the parameter. So RSA with an
  unknown key size is `quantum-vulnerable`, not `broken`.
- An algorithm that fixes its curve, as X25519 or Ed25519, has its name as its parameter.
- A profile holds every rule of its base. So a stricter profile never gives a less severe status.

## Limits

- vet has no signature for finite field Diffie-Hellman. The rules `ir8547/dh` and
  `nsa-2026-12/dh-modulus` match no use of this version of vet.
- The NSA advisory also names pairing-based cryptography. No rule judges it, because vet has no
  signature for it.
- No rule judges ChaCha20, ChaCha20-Poly1305, BLAKE2, BLAKE3, SHA-224, SHA-512/224 or SHA3-224.
  vet gives them the status `unknown`.
- The rule `nsa-2026-12/root-rsa` needs a root or CA key. vet marks a key as a root key when the
  same function of a Go or Python file also makes a CA certificate. vet does not mark a root key in
  Java or JavaScript.
- `cnsa-2.0` is a reserved name. This version of vet does not ship it, and the config value
  `cnsa-2.0` is a configuration error. A team that wants the strict CNSA reading of RSA writes a
  policy rule on the key size:

```yaml
version: 2
rules:
  - id: rsa-below-3072
    description: An RSA key has 3072 bits or more.
    when: >-
      finding.family == "crypto" && finding.crypto.algorithm == "RSA" &&
      has(finding.crypto.key_bits) && finding.crypto.key_bits < 3072
    action: fail
```

## Profiles and rules

The tables come from the code. `make golden` writes them.

<!-- crypto-rules:table:start -->

Rules version: 1

| Profile | Title | Base | Rules |
| --- | --- | --- | --- |
| `nist-ir-8547` | NIST IR 8547 |  | `classical/md5`, `classical/md5-signature`, `classical/sha1`, `classical/sha1-signature`, `classical/des`, `classical/3des`, `classical/rc4`, `classical/blowfish`, `classical/dsa`, `classical/rsa-short`, `classical/ecb`, `ir8547/rsa`, `ir8547/ecdsa`, `ir8547/ecdh`, `ir8547/eddsa`, `ir8547/x25519`, `ir8547/dh`, `ir8547/sha2`, `ir8547/sha3`, `ir8547/aes`, `ir8547/hmac` |
| `nsa-2026-12` | NSA advisory of December 2026 | `nist-ir-8547` | `classical/md5`, `classical/md5-signature`, `classical/sha1`, `classical/sha1-signature`, `classical/des`, `classical/3des`, `classical/rc4`, `classical/blowfish`, `classical/dsa`, `classical/rsa-short`, `classical/ecb`, `ir8547/rsa`, `ir8547/ecdsa`, `ir8547/ecdh`, `ir8547/eddsa`, `ir8547/x25519`, `ir8547/dh`, `ir8547/sha2`, `ir8547/sha3`, `ir8547/aes`, `ir8547/hmac`, `nsa-2026-12/curves`, `nsa-2026-12/eddsa`, `nsa-2026-12/dsa`, `nsa-2026-12/dh-modulus`, `nsa-2026-12/root-rsa` |
| `cnsa-2.0` | Reserved. This version of vet does not ship it. | | |

| Rule | Match | Status | Deprecated after | Disallowed after | Source |
| --- | --- | --- | --- | --- | --- |
| `classical/md5` | algorithm in (MD5) | broken |  |  | [source](https://www.rfc-editor.org/rfc/rfc6151) |
| `classical/md5-signature` | hash in (MD5) and operation in (sign, verify) | broken |  |  | [source](https://www.rfc-editor.org/rfc/rfc6151) |
| `classical/sha1` | algorithm in (SHA-1) | broken |  |  | [source](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) |
| `classical/sha1-signature` | hash in (SHA-1) and operation in (sign, verify) | broken |  |  | [source](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar2.pdf) |
| `classical/des` | algorithm in (DES) | broken |  |  | [source](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-67r2.pdf) |
| `classical/3des` | algorithm in (3DES) | broken |  |  | [source](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar2.pdf) |
| `classical/rc4` | algorithm in (RC4) | broken |  |  | [source](https://www.rfc-editor.org/rfc/rfc7465) |
| `classical/blowfish` | algorithm in (Blowfish) | broken |  |  | [source](https://sweet32.info/SWEET32_CCS16.pdf) |
| `classical/dsa` | algorithm in (DSA) | not-approved |  |  | [source](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf) |
| `classical/rsa-short` | algorithm in (RSA) and parameter below 2048 bits | broken |  |  | [source](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar2.pdf) |
| `classical/ecb` | mode in (ECB) | broken |  |  | [source](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar3.ipd.pdf) |
| `ir8547/rsa` | algorithm in (RSA) | quantum-vulnerable | 2030 | 2035 | [source](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) |
| `ir8547/ecdsa` | algorithm in (ECDSA) | quantum-vulnerable | 2030 | 2035 | [source](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) |
| `ir8547/ecdh` | algorithm in (ECDH) | quantum-vulnerable | 2030 | 2035 | [source](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) |
| `ir8547/eddsa` | algorithm in (EdDSA, Ed25519, Ed448) | quantum-vulnerable | 2030 | 2035 | [source](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) |
| `ir8547/x25519` | algorithm in (X25519, X448) | quantum-vulnerable | 2030 | 2035 | [source](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) |
| `ir8547/dh` | algorithm in (DH) | quantum-vulnerable | 2030 | 2035 | [source](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) |
| `ir8547/sha2` | algorithm in (SHA-256, SHA-384, SHA-512, SHA-512/256) | acceptable |  |  | [source](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) |
| `ir8547/sha3` | algorithm in (SHA3-256, SHA3-384, SHA3-512, SHAKE128, SHAKE256) | acceptable |  |  | [source](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) |
| `ir8547/aes` | algorithm in (AES) | acceptable |  |  | [source](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) |
| `ir8547/hmac` | algorithm in (HMAC) | acceptable |  |  | [source](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar2.pdf) |
| `nsa-2026-12/curves` | algorithm in (ECDH, ECDSA, X25519, X448) and parameter not in (P-384, P-521) | not-approved |  |  | [source](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), page 1 |
| `nsa-2026-12/eddsa` | algorithm in (EdDSA, Ed25519, Ed448) | not-approved |  |  | [source](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), page 1 |
| `nsa-2026-12/dsa` | algorithm in (DSA) | not-approved |  |  | [source](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), page 1 |
| `nsa-2026-12/dh-modulus` | algorithm in (DH) and parameter below 3072 bits | not-approved |  |  | [source](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), page 7 |
| `nsa-2026-12/root-rsa` | algorithm in (RSA) and operation in (keygen) and parameter below 3072 bits and root or CA key | not-approved |  |  | [source](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), page 2 |

<!-- crypto-rules:table:end -->

## Add or change a rule

1. Open the primary source. Add the row to the YAML file of the source in `internal/crypto/rules`.
   A row of the NSA advisory also gets a `quote` and a `page`. A test checks the quote against the
   text of the advisory.
2. Add a case to `TestJudge` in `internal/crypto/rules/rules_test.go`.
3. Raise `Version` in `internal/crypto/rules/version.go`. `TestRulesVersionMatchesTheData` prints
   the row to add to `Hashes`.
4. Run `make golden` and read the diff of this file.
