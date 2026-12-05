# Code usage, AI and crypto inventory

A scan of a directory or of a git clone also reads the source files of Python, JavaScript,
TypeScript, Java, Go, C#, Rust, PHP and Ruby. `plugins.codeusage.enabled: false` turns this off.
vet then reports:

- **Code usage.** The packages that the code imports, and the files that import them. Each package
  finding says whether the project uses the package.
- **AI capabilities.** The LLM SDKs, agent frameworks, MCP libraries, ML frameworks, model
  runtimes, vector stores and tokenizers that the code calls, with each code site.
- **Crypto capabilities.** The algorithms (such as SHA-256, AES, RSA and Argon2), the protocols
  (TLS, SSH), the certificates (X.509) and the tokens (JWT) that the code uses. A weak algorithm,
  such as MD5, SHA-1, DES or RC4, has the `weak` tag.

```bash
vet scan . --report cyclonedx=../bom.json
```

Write the BOM outside the project directory. vet reads the CycloneDX and SPDX files in the
directory as SBOMs, so a `bom.json` in the project becomes part of the next scan.

## xBOM and CBOM

The `cyclonedx` report holds each AI capability as a component and each crypto capability as a
`cryptographic-asset`. The format is CycloneDX 1.7.

Each crypto asset of a crypto capability is a `cryptographic-asset` component nested under the
component of its capability. Its `bom-ref` is `xbom:<signature id>/` and the asset key with `/`
between the parts, as `xbom:crypto.rsa/RSA/2048////keygen/`. Its name is the algorithm with the
parameter, the mode and the hash that vet knows, as `RSA-2048`, `AES-256-GCM`, `ECDSA-P-256-SHA-1`
or `HMAC-SHA-256`. An asset with no algorithm has the name `unknown`. Its algorithm properties hold:

- `primitive`. A block cipher in an authenticated mode, as AES-GCM or AES-CCM, is `ae`. RSA is
  `signature` for a signature or a PSS padding, else `pke`.
- `algorithmFamily` when the CycloneDX registry has the family. RSA has a family only with a scheme:
  `RSASSA-PSS` for a PSS padding, `RSAES-OAEP` for an OAEP padding, and `RSASSA-PKCS1` or
  `RSAES-PKCS1` for a PKCS1v15 padding with a signature or an encryption. A generic EC key has no
  family.
- `ellipticCurve` for a curve, as `nist/P-256`. A curve that the CycloneDX enumeration does not have
  goes in the property `safedep:crypto:curve`.
- `parameterSetIdentifier` for a key size or a parameter set, and the digest length for a hash, as
  `256` for SHA-256.
- `mode`, `padding` and `cryptoFunctions` from the operation. A mode or a padding that CycloneDX does
  not list is `other`.
- `classicalSecurityLevel` and `nistQuantumSecurityLevel` when vet knows them.

The evidence lists each call of the asset. The properties hold the tags of the capability, the
library, the hash of an HMAC, a signature or a key derivation (`safedep:crypto:hash`), and with a
crypto profile the status, the rule and the profile. An asset with the status `unknown` has no rule.
A capability with no crypto asset keeps its component as it was.

## Crypto assets

A crypto capability also holds its crypto assets in the JSON report (`crypto_assets`). A crypto asset
is one algorithm with its parameter, hash, mode, padding and operation, as RSA-2048 keygen or
AES-256-GCM encrypt, with every call that uses it. vet reads each value from the call:

- a literal in the call, as `rsa.GenerateKey(rand.Reader, 2048)`,
- a keyword argument, as `key_size=2048`,
- a property of an object in the call, as `{ modulusLength: 2048 }`,
- a local name with a literal value in the same file, as `bits = 3072`,
- a name that a library gives, as `elliptic.P256()` or `hashlib.sha256`,
- a string that names the algorithm, as `Cipher.getInstance("AES/GCM/NoPadding")`,
  `createCipheriv('aes-256-gcm', ...)` or `hashlib.new("md5")`.

A value that vet does not know is absent, and the label of the asset says so, as `RSA (size ?)` or
`unknown algorithm`. When the code can give two or more key sizes, vet keeps the smallest. When a
value can be a literal or an unknown value, as `options.hashAlgo || 'sha256'`, vet does not know it.
When the name of the algorithm can have two or more values, vet does not know the algorithm: a
variable that a `switch` sets to `"DES"`, `"DESede"` or `"AES"`, or a call of a variable that holds
`hashes.SHA256`, `hashes.SHA384` or `hashes.SHA512`. The call is one asset with the facts that all
its values share, as the operation.

A hash object that a crypto call takes as an argument is the hash of that call, not an asset of its
own: `hashes.SHA1()` in `hmac.HMAC(key, hashes.SHA1())`, `sha256.New()` in `rsa.EncryptOAEP`, `new
SHA1Digest()` in `new HMac(...)` and `OpenSSL::Digest.new('SHA1')` in `OpenSSL::HMAC.hexdigest`. The
hash of an MGF1 in an OAEP or PSS padding is not the hash of the padding, so the asset does not get
it. A hash object in a call that gives no asset, as `hashes.Hash(hashes.SHA1())` or
`PBKDF2HMAC(algorithm=hashes.SHA256(), ...)`, stays a hash asset.

A call that takes the algorithm by name from a variable, as `hashlib.new(name)`,
`MessageDigest.getInstance(alg)` or `crypto.createCipheriv(alg, key, iv)`, gives an asset with an
unknown algorithm only when the scan has a crypto profile. A name that vet cannot read, as
`"SM4/CBC/PKCS5Padding"`, is the same. With no profile, these calls add nothing to the report.

A key of a generic elliptic curve API, as `ec.generate_private_key(ec.SECP256R1())` or Java
`KeyPairGenerator.getInstance("EC")`, has the algorithm `EC` and its curve. The key can serve ECDSA or
ECDH, so vet does not state one. A signing call states ECDSA.

vet does not know:

- a value from a function parameter, from another file or from a field,
- a value that a second call sets, as the key size of `KeyPairGenerator.initialize(2048)` in Java,
- the default of a library or of a toolchain, as the curve that a TLS library offers,
- the crypto inside a dependency, TLS settings, and certificates and keys in files,
- a Node signature call, `crypto.createSign`, `crypto.createVerify` or `crypto.sign`: it gives no
  asset. For a pyca `key.sign(...)` call, vet reads the padding or the `ec.ECDSA(...)` argument, not
  the call.

On the 31 repositories of the crypto corpus, vet did not know the key size or curve of 13.1 % of the
crypto uses, and of 32.1 % of the uses that take one. A Java key gets its size or curve in a second
call, `initialize`, so vet knows none of them. A Python key size often comes from a parameter or a
field, as `key_size=self.size`. [test/cryptocorpus](../test/cryptocorpus/README.md) has the numbers
of each language.

A call that names its use, as `hashlib.md5(data, usedforsecurity=False)`, has `not_security` on its
occurrence. vet reads the parameters for Python, Go, JavaScript, TypeScript and Java. For PHP and
Ruby it also reads a string that names the algorithm, as `hash_hmac('sha256', ...)`,
`openssl_encrypt($data, 'aes-256-gcm', ...)` or `OpenSSL::Cipher.new('aes-128-cbc')`. For C# and Rust
it gives the algorithm and the values that the callee fixes.

vet cannot tell XChaCha20-Poly1305 from ChaCha20-Poly1305 for PyCryptodome, because the nonce size
selects the algorithm. vet gives the algorithm unknown for `ChaCha20_Poly1305.new`.

With no crypto profile, vet judges nothing: an asset has no status. Set
`plugins.crypto.options.profile` to `nist-ir-8547` or `nsa-2026-12` to judge each asset and to get a
finding for each call of a broken, not approved or quantum-vulnerable asset. See
[controls.md](controls.md#crypto). [crypto-rules.md](crypto-rules.md) describes the crypto profiles.
No finding does not mean that the code is quantum-safe.

## Read the capabilities

In a terminal, the scan view shows an "AI and crypto" table under the findings. The table shows AI
first, then weak crypto, then the other crypto, with the first code site of each. To list every
capability and every code site of the last scan, with no new scan:

```bash
vet report capability list
vet report capability list --tag cryptography --tag weak
```

## Pull request mode

With `--base-ref`, each capability says whether the change adds or removes it. The `ai-bom-delta`
control reports a new LLM SDK, agent framework or MCP library. A policy rule can fail the gate on
it:

```yaml
  - id: no-new-ai-library
    when: finding.control_id == "ai-bom-delta"
    action: fail
```

## Requirements

The code analysis runs on your machine and sends no source code. It needs a vet build with CGO.
Each channel of [install.md](install.md) ships one. A build with `CGO_ENABLED=0` scans with no
code usage, and the scan view says that the build has no code analysis. Only an explicit
`plugins.codeusage.enabled: true` also records a diagnostic.
