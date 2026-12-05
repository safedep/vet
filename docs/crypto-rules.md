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
| `unknown` | No rule of the profile judges the algorithm, or vet does not know a value that the rules need, as the hash of an HMAC. |

## How vet judges a use

- Every rule of the profile that matches applies. The most severe status wins, in the order of the
  table above.
- The rule of a verdict is the first rule with the winning status, in the order of the profile. On a
  tie, a rule of the profile wins over a rule of its base. So `nsa-2026-12/dsa` is the rule of DSA
  under `nsa-2026-12`.
- The fix is the fix of the rule for the operation of the use, else its default fix. A profile can
  replace the fix of a rule of its base. Under `nsa-2026-12`, the fixes name ML-KEM-1024 and
  ML-DSA-87, the parameter sets of CNSA 2.0 on page 6 of the advisory.
- The dates are the earliest dates of the rules that match. A `broken` or `not-approved` use has no
  date, because it is not allowed now. So a use that `nsa-2026-12` does not approve shows no date of
  NIST IR 8547.
- A condition on the parameter does not hold when vet does not know the parameter. So RSA with an
  unknown key size is `quantum-vulnerable`, not `broken`.
- A condition on a curve holds only for a curve. A key size, as 384, is not a curve.
- An algorithm that fixes its curve, as X25519 or Ed25519, has its name as its parameter.
- A signature with a hash and no operation, as `Signature.getInstance("SHA1withRSA")` in Java, can
  sign or verify. vet judges it both ways. When the two statuses differ, the less severe one holds:
  MD2, MD4 and MD5 in a signature are `broken` both ways, and SHA-1 in a signature is
  `not-approved`. A use with
  an OAEP padding is an encryption, not a signature.
- A profile holds every rule of its base. So a stricter profile never gives a less severe status.

## Limits

- vet has no signature for finite field Diffie-Hellman. The rules `ir8547/dh` and
  `nsa-2026-12/dh-modulus` match no use of this version of vet.
- The NSA advisory also names pairing-based cryptography. No rule judges it, because vet has no
  signature for it.
- NIST does not approve ChaCha20, ChaCha20-Poly1305, XChaCha20-Poly1305, BLAKE2 or BLAKE3, and no
  rule of the two profiles judges them. vet gives them the status `unknown`.
- vet knows RIPEMD-160 and RC2, and gives them the status `unknown`. No NIST or IETF page that this
  version cites states their status.
- `nsa-2026-12` does not judge symmetric crypto. AES-128 and SHA-256 are `acceptable` under
  `nsa-2026-12` by the rules of its base, `nist-ir-8547`. The CNSA 2.0 table of the advisory asks
  for AES-256 and for SHA-384 or SHA-512.
- The rule `nsa-2026-12/root-rsa` needs a root or CA key. vet marks a key as a root key when the
  same function of a Go or Python file also makes a CA certificate: the Go literal
  `x509.Certificate{IsCA: true}` or the Python call `x509.BasicConstraints(ca=True)`. A footnote of
  the advisory says that 2K may be required for legacy support in certain instances. The rule has
  these limits:
  - Each key that the function makes is a root key, also a leaf key. A leaf RSA-2048 key in such a
    function gets `nsa-2026-12/root-rsa`.
  - The top level of a file is no function. A script that makes its CA and its keys at the top
    level, as a test script that writes certificates, marks no root key.
  - vet does not see `tpl.IsCA = true` after the literal, `IsCA: isCA` with a variable, or a key that
    a helper function makes, as in mkcert. vet does not mark a root key in Java or JavaScript.
  - `root` is part of the asset key. A root key and a leaf key of one size are two assets, also in a
    scan with no profile.
  - In pull request mode, a change that adds a CA certificate to a function makes the key of that
    function a new asset, so its call is `ADDED`.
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

Rules version: 6

| Profile | Title | Base | Rules |
| --- | --- | --- | --- |
| `nist-ir-8547` | NIST IR 8547 |  | `classical/md5`, `classical/md4`, `classical/md2`, `classical/md4-signature`, `classical/md2-signature`, `classical/md5-signature`, `classical/hmac-md5`, `classical/sha1`, `classical/sha1-signature`, `classical/sha1-verify`, `classical/des`, `classical/3des`, `classical/rc4`, `classical/blowfish`, `classical/dsa`, `classical/rsa-short`, `classical/ec-short`, `classical/dh-short`, `classical/ecb`, `ir8547/rsa`, `ir8547/ecdsa`, `ir8547/ecdh`, `ir8547/ec`, `ir8547/eddsa`, `ir8547/x25519`, `ir8547/dh`, `ir8547/sha2`, `ir8547/sha3`, `ir8547/hash-224`, `ir8547/aes`, `ir8547/hmac`, `ir8547/hmac-sha1` |
| `nsa-2026-12` | NSA advisory of December 2026 | `nist-ir-8547` | `classical/md5`, `classical/md4`, `classical/md2`, `classical/md4-signature`, `classical/md2-signature`, `classical/md5-signature`, `classical/hmac-md5`, `classical/sha1`, `classical/sha1-signature`, `classical/sha1-verify`, `classical/des`, `classical/3des`, `classical/rc4`, `classical/blowfish`, `classical/dsa`, `classical/rsa-short`, `classical/ec-short`, `classical/dh-short`, `classical/ecb`, `ir8547/rsa`, `ir8547/ecdsa`, `ir8547/ecdh`, `ir8547/ec`, `ir8547/eddsa`, `ir8547/x25519`, `ir8547/dh`, `ir8547/sha2`, `ir8547/sha3`, `ir8547/hash-224`, `ir8547/aes`, `ir8547/hmac`, `ir8547/hmac-sha1`, `nsa-2026-12/curves-key-agree`, `nsa-2026-12/curves-signature`, `nsa-2026-12/curves-ec`, `nsa-2026-12/eddsa`, `nsa-2026-12/dsa`, `nsa-2026-12/dh-modulus`, `nsa-2026-12/root-rsa` |
| `cnsa-2.0` | Reserved. This version of vet does not ship it. | | |

| Rule | Match | Status | Deprecated after | Disallowed after | Source |
| --- | --- | --- | --- | --- | --- |
| `classical/md5` | algorithm in (MD5) | broken |  |  | [source](https://www.rfc-editor.org/rfc/rfc6151) |
| `classical/md4` | algorithm in (MD4) | broken |  |  | [source](https://www.rfc-editor.org/rfc/rfc6150) |
| `classical/md2` | algorithm in (MD2) | broken |  |  | [source](https://www.rfc-editor.org/rfc/rfc6149) |
| `classical/md4-signature` | hash in (MD4) and operation in (sign, verify) | broken |  |  | [source](https://www.rfc-editor.org/rfc/rfc6150) |
| `classical/md2-signature` | hash in (MD2) and operation in (sign, verify) | broken |  |  | [source](https://www.rfc-editor.org/rfc/rfc6149) |
| `classical/md5-signature` | hash in (MD5) and operation in (sign, verify) | broken |  |  | [source](https://www.rfc-editor.org/rfc/rfc6151) |
| `classical/hmac-md5` | algorithm in (HMAC) and hash in (MD5) | not-approved |  |  | [source](https://www.rfc-editor.org/rfc/rfc6151) |
| `classical/sha1` | algorithm in (SHA-1) | broken |  |  | [source](https://doi.org/10.6028/NIST.IR.8547) |
| `classical/sha1-signature` | hash in (SHA-1) and operation in (sign) | broken |  |  | [source](https://doi.org/10.6028/NIST.SP.800-131Ar2) |
| `classical/sha1-verify` | hash in (SHA-1) and operation in (verify) | not-approved |  |  | [source](https://doi.org/10.6028/NIST.SP.800-131Ar2) |
| `classical/des` | algorithm in (DES) | broken |  |  | [source](https://doi.org/10.6028/NIST.SP.800-67r2) |
| `classical/3des` | algorithm in (3DES) | broken |  |  | [source](https://doi.org/10.6028/NIST.SP.800-131Ar2) |
| `classical/rc4` | algorithm in (RC4) | broken |  |  | [source](https://www.rfc-editor.org/rfc/rfc7465) |
| `classical/blowfish` | algorithm in (Blowfish) | broken |  |  | [source](https://sweet32.info/SWEET32_CCS16.pdf) |
| `classical/dsa` | algorithm in (DSA) | not-approved |  |  | [source](https://doi.org/10.6028/NIST.FIPS.186-5) |
| `classical/rsa-short` | algorithm in (RSA) and parameter below 2048 bits | broken |  |  | [source](https://doi.org/10.6028/NIST.SP.800-131Ar2) |
| `classical/ec-short` | algorithm in (ECDSA, ECDH, EC) and parameter in (P-192) | broken |  |  | [source](https://doi.org/10.6028/NIST.SP.800-131Ar2) |
| `classical/dh-short` | algorithm in (DH) and parameter below 2048 bits | broken |  |  | [source](https://doi.org/10.6028/NIST.SP.800-131Ar2) |
| `classical/ecb` | mode in (ECB) | broken |  |  | [source](https://doi.org/10.6028/NIST.IR.8459) |
| `ir8547/rsa` | algorithm in (RSA) | quantum-vulnerable | 2030 | 2035 | [source](https://doi.org/10.6028/NIST.IR.8547) |
| `ir8547/ecdsa` | algorithm in (ECDSA) | quantum-vulnerable | 2030 | 2035 | [source](https://doi.org/10.6028/NIST.IR.8547) |
| `ir8547/ecdh` | algorithm in (ECDH) | quantum-vulnerable | 2030 | 2035 | [source](https://doi.org/10.6028/NIST.IR.8547) |
| `ir8547/ec` | algorithm in (EC) | quantum-vulnerable | 2030 | 2035 | [source](https://doi.org/10.6028/NIST.IR.8547) |
| `ir8547/eddsa` | algorithm in (EdDSA, Ed25519, Ed448) | quantum-vulnerable | 2030 | 2035 | [source](https://doi.org/10.6028/NIST.IR.8547) |
| `ir8547/x25519` | algorithm in (X25519, X448) | quantum-vulnerable | 2030 | 2035 | [source](https://doi.org/10.6028/NIST.IR.8547) |
| `ir8547/dh` | algorithm in (DH) | quantum-vulnerable | 2030 | 2035 | [source](https://doi.org/10.6028/NIST.IR.8547) |
| `ir8547/sha2` | algorithm in (SHA-256, SHA-384, SHA-512, SHA-512/256) | acceptable |  |  | [source](https://doi.org/10.6028/NIST.IR.8547) |
| `ir8547/sha3` | algorithm in (SHA3-256, SHA3-384, SHA3-512, SHAKE128, SHAKE256) | acceptable |  |  | [source](https://doi.org/10.6028/NIST.IR.8547) |
| `ir8547/hash-224` | algorithm in (SHA-224, SHA-512/224, SHA3-224) | acceptable |  | 2030 | [source](https://doi.org/10.6028/NIST.IR.8547) |
| `ir8547/aes` | algorithm in (AES) | acceptable |  |  | [source](https://doi.org/10.6028/NIST.IR.8547) |
| `ir8547/hmac` | algorithm in (HMAC) and hash in (SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, SHA-512/256, SHA3-224, SHA3-256, SHA3-384, SHA3-512) | acceptable |  |  | [source](https://doi.org/10.6028/NIST.SP.800-131Ar2) |
| `ir8547/hmac-sha1` | algorithm in (HMAC) and hash in (SHA-1) | acceptable |  | 2030 | [source](https://doi.org/10.6028/NIST.IR.8547) |
| `nsa-2026-12/curves-key-agree` | algorithm in (ECDH, X25519, X448) and parameter not in (P-384, P-521) | not-approved |  |  | [source](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), page 1 |
| `nsa-2026-12/curves-signature` | algorithm in (ECDSA) and parameter not in (P-384, P-521) | not-approved |  |  | [source](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), page 1 |
| `nsa-2026-12/curves-ec` | algorithm in (EC) and parameter not in (P-384, P-521) | not-approved |  |  | [source](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), page 1 |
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
5. Run `TestMeasure` of [test/cryptocorpus](../test/cryptocorpus/README.md). The hand labels state
   the status of each profile from the rule table, so a changed rule changes the status of the
   labels that it matches. Update those labels and the numbers in its README.
