# Crypto corpus harness

This directory measures the crypto assets of vet on the 31 repositories of `test/callargs/pins.txt`
in `safedep/code`. It gives the numbers of the exit criteria E4, E7, E8, E9 and E10 of the crypto
engine. The section [Numbers](#numbers) holds the numbers of the last run that a person committed.

The tests have the build tag `cryptocorpus`, so `go test ./...` does not run them. They skip with a
message when `CRYPTOCORPUS_DIR` is not set.

| File | Content |
| --- | --- |
| `corpus_test.go` | The corpus, the pins, the build of the vet binary of this checkout, and one scan |
| `sites_test.go` | The map from a labelled slot of `sites.json` to the fact that a crypto block reads |
| `measure_test.go` | `TestMeasure`: E7, E8 and E9 |
| `unchanged_test.go` | `TestDefaultScanIsUnchanged`: E4 |
| `perf_test.go` | `TestPerf`: E10 |
| `labels.yaml` | 120 hand labels for E8 |

## Run

The harness reads `pins.txt` and `sites.json` from the `safedep/code` module of `go.mod`, so a bump
of the pin moves the labels and the pins together. The corpus takes about 670 MB.

```bash
code=$(go list -m -f '{{.Dir}}' github.com/safedep/code)
export CRYPTOCORPUS_DIR=$(bash "$code/scripts/fetch_callargs_corpus.sh" "$(mktemp -d)")
export CRYPTOCORPUS_OUT=$(mktemp -d)
git worktree add /tmp/vet-base origin/v2 && (cd /tmp/vet-base && go build -o /tmp/vet-base.bin ./cmd/vet)
export VET_BASE_BIN=/tmp/vet-base.bin

go test -tags cryptocorpus -run TestMeasure -count=1 -timeout 15m -v ./test/cryptocorpus/
go test -tags cryptocorpus -run TestDefaultScanIsUnchanged -count=1 -timeout 15m -v ./test/cryptocorpus/
go test -tags cryptocorpus -run TestPerf -count=1 -timeout 15m -v ./test/cryptocorpus/   # three times
```

Each scan runs with its own empty `HOME`, `--ephemeral --no-cache --mode plain`, the SafeDep
endpoints set to a closed port, and `VET_PLUGINS_ACTIONREFS_ENABLED=false`. So each SafeDep call
fails in the same way, with no network. `CRYPTOCORPUS_REPOS` limits a run to some repositories, as
`go/mkcert,java/jjwt`.

`TestMeasure` takes about 6 minutes, `TestDefaultScanIsUnchanged` about 10 minutes, and one run of
`TestPerf` about 9 minutes. The files in `CRYPTOCORPUS_OUT`:

| File | Test | Content |
| --- | --- | --- |
| `measure.txt` | `TestMeasure` | The tables of E7, E8 and E9 |
| `detail.tsv` | `TestMeasure` | Each slot that is not right, with its outcome |
| `labels.tsv` | `TestMeasure` | Each label fact that vet does not match |
| `labels.pick.yaml` | `TestMeasure -args -pick` | The sites of the pick rule, with the labels that exist |
| `e4.txt` | `TestDefaultScanIsUnchanged` | The result of each repository |
| `e4-*.diff` | `TestDefaultScanIsUnchanged` | The first 20 lines that differ, for each output that differs |
| `perf.txt` | `TestPerf` | One line for each scan of each run |
| `perf-median.txt` | `TestPerf` | The median of each repository and the sums |

No file holds a raw report of the corpus.

## E7: parameters

A slot of `sites.json` is in the measure when a crypto block of vet reads the same slot of the same
callee. `expect` in `sites_test.go` holds the map:

| Sites | Fact |
| --- | --- |
| Go `ecdsa.GenerateKey` argument 0, `rsa.GenerateKey` argument 1 | The curve, the key size |
| Python `rsa.generate_private_key` `key_size`, `ec.generate_private_key` argument 0 | The key size, the curve |
| Python `hmac.new` `digestmod` | The hash |
| JavaScript `generateKeyPair` and `generateKeyPairSync` `modulusLength` and `namedCurve` | The key size, the curve |
| JavaScript `createHash`, `createHmac`, `createCipheriv` argument 0 | The algorithm, the hash, the cipher |
| Java `getInstance` of `MessageDigest`, `KeyPairGenerator`, `KeyFactory`, `Signature`, `Cipher`, `Mac`, `KeyGenerator` | The facts of the name |

The other slots are `out of scope`: `tls.Config` fields, JWT algorithms, `SecretKeySpec`,
`PBEKeySpec`, `SSLContext`, the public exponent, and Go `hmac.New`, whose label holds only the name
`New`. No crypto block reads the slots of the pyca `Cipher` call: vet reads the algorithm from the
call of `algorithms.AES` and no mode. paramiko `RSAKey.generate` has no crypto block.

The outcome of a slot compares the wanted value, in the canonical name of `internal/crypto/names`,
with the assets at the file and line of the slot whose callee ends in the method of the slot:

- `right`: one asset has each wanted fact.
- `wrong`: an asset has another value for a wanted fact.
- `unknown`: the assets have no value for a wanted fact.
- `no-asset`: vet has no asset of the callee at the line. It counts as unknown for E7.
- `no-name`: the wanted value has no canonical name, as `md4` or `getattr`. It is not in the measure.

E7 fails when `wrong` is more than 1.0 % of the slots or `right` is less than 95 %.

## E8: hand labels

The pick rule: for each language, sort the lines with a crypto asset by
`sha256("<language>/<repository>/<file>:<line>")`, and take the first 30. A crypto asset comes only
from a signature with a crypto block, so each picked line has one. `-args -pick` writes the current
pick, and `measure.txt` counts the labels that are not in it. A change of a crypto block can move the
pick. Then label the new sites and drop the old ones.

A person writes each label from the code, not from the output of vet:

- `algorithm`, `parameter`, `hash`, `mode` and `padding` in the canonical names of
  `internal/crypto/names`. `?` is a fact that the file does not give, as a key size from a parameter.
  vet is right on `?` when it gives no value.
- `operation`: the operation of the call, or of the call that takes it as an argument, as `sign` for
  `key.sign(data, ec.ECDSA(hashes.SHA256()))`. A call that leaves the operation to a later call, as
  `Cipher.getInstance`, `aes.NewCipher` or a key type conversion, is `?`. A hash object is `hash`.
- `root`: the key of a root or CA certificate.
- `use`: `not-security` by the rules of the crypto use checks in `docs/controls.md`, else `security`.
- `status`: the rule table of `internal/crypto/rules` applied to the facts, for each profile.

When a line has two crypto calls, the label names the call with a crypto block. The note says so.

`TestMeasure` compares the asset at the line with the labelled algorithm, else the first asset. The
status counts only when vet gives a status other than `unknown`. E8 fails when the algorithm, the
operation or a status is right on less than 95 % of the labels. The use is reported, not gated.

## E9: unknown parameters

The share of crypto occurrences whose algorithm takes a key size or a curve (`report.NeedsParameter`)
and has no parameter, for each language. It is reported, not gated.

## E4: the default scan does not change

`TestDefaultScanIsUnchanged` needs `VET_BASE_BIN`, a vet binary of `origin/v2`. For each repository
it runs the base binary two times and the head binary one time, with no crypto profile. Each scan
writes the table to stdout and the `plain`, `markdown`, `sarif`, `json` and `cyclonedx` reports with
`--report`. It compares stdout, stderr and each report after these masks:

- the scan id, a UUID, a time, the tool version and an elapsed time;
- a step line that shows only when a step is slow: the time at the end of a step line, the line of the
  code index, and the progress line of the package checks;
- `json`: each `crypto_assets` field;
- `cyclonedx`: the nested `components` of each `xbom:` component.

A difference between the two base runs is noise of the method, and the test fails on it apart from a
difference of the code. The test keeps the SHA-256 of each masked output.

## E10: scan time

Each run of `TestPerf` scans each repository with the base binary, the head binary, and the head
binary with `VET_PLUGINS_CRYPTO_OPTIONS_PROFILE=nist-ir-8547`, `-o json`. The order of the three
turns with each repository. A run appends to `perf.txt`. With three runs or more in the file, E10
fails when the sum of the medians is slower than the base by more than 10 % with no profile or 20 %
with the profile, or when one repository is slower by more than 25 % and 2 s.

## Numbers

Runs of 5 December 2026 on the corpus of `safedep/code` at `36a2ed7`. The base binary is `origin/v2`
at `c005ff7e`. The machine has 4 cores (`Intel(R) Xeon(R) Processor @ 2.10GHz`, a virtual machine),
15 GiB of memory, Linux 6.18 amd64 and go1.27.3.

### E7

| Language | Slots | Right | Wrong | Unknown | No asset | No name | Out of scope |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Go | 229 | 229 (100.0 %) | 0 | 0 | 0 | 0 | 135 |
| Python | 29 | 29 (100.0 %) | 0 | 0 | 0 | 2 | 94 |
| JavaScript, TypeScript | 50 | 49 (98.0 %) | 0 | 0 | 1 | 1 | 136 |
| Java | 79 | 76 (96.2 %) | 0 | 1 | 2 | 2 | 116 |
| Total | 387 | 383 (99.0 %) | 0 (0.0 %) | 1 | 3 | 5 | 481 |

The slots with no asset: `KeyFactory.getInstance("DSA")` and `("EC")` in netty `SslContext.java`
(the signature takes only the RSA names), and `crypto.createHmac('sha1', ...)` in parse-server
`OAuth1Client.js` (the call graph does not give the callee). The unknown slot is
`KeyPairGenerator.getInstance(algorithm)` in netty `SelfSignedCertificate.java`: the field holds
"RSA" or "EC", so vet does not know the algorithm. MD4 is now a canonical name, so its slot counts.

### E8

120 labels, all in the current pick.

| Language | Algorithm | Operation | Use | Status `nist-ir-8547` | Status `nsa-2026-12` |
| --- | --- | --- | --- | --- | --- |
| Go | 29/30 (96.7 %) | 30/30 (100.0 %) | 23/23 | 28/28 | 28/28 |
| Python | 29/30 (96.7 %) | 26/30 (86.7 %) | 22/22 | 26/26 | 24/26 |
| JavaScript, TypeScript | 29/30 (96.7 %) | 30/30 (100.0 %) | 22/22 | 28/28 | 28/28 |
| Java | 29/30 (96.7 %) | 30/30 (100.0 %) | 10/11 | 19/19 | 18/19 |
| Total | 116/120 (96.7 %) | 116/120 (96.7 %) | 77/78 (98.7 %) | 101/101 (100.0 %) | 98/101 (97.0 %) |

The labels that vet does not match:

| Site | Fact | Label | vet | Cause |
| --- | --- | --- | --- | --- |
| minio `internal/kms/secret-key.go:144` | algorithm | AES | none | `cipher.NewGCM(block)` takes the block of an `aes.NewCipher` call before it |
| authlib `_jwe_enc_cryptodome.py:50` | algorithm | XChaCha20-Poly1305 | none | The nonce length decides between ChaCha20-Poly1305 and XChaCha20-Poly1305 |
| parse-server `GridFSBucketAdapter.js:114` | algorithm | AES | none | The name is in `this._algorithm`, which the constructor sets |
| spring-security `RsaSecretEncryptor.java:184` | algorithm | RSA | none | The name comes from a method of an enum |
| 4 Python sites | operation | sign, verify | none | `ec.ECDSA(...)` and `padding.PKCS1v15()` as arguments of `sign` and `verify` |
| community.crypto `tests/create-certificates.py:162` and `:270` | status `nsa-2026-12` | not-approved | quantum-vulnerable | The script makes its root keys at the top level of the file, which is no function, so vet marks no root key |
| netty `Digester.java:40` | use | not-security | security | The directory is `example`, and the rule names `examples` |
| spring-security `NimbusJwtEncoderDecoderTests.java:90` | status `nsa-2026-12` | not-approved | quantum-vulnerable | `initialize` on the next line sets the curve |

The first run gave the algorithm right on 113 of 120 labels. It showed that the parser
`algorithm-name` did not read `KeyGenerator.getInstance("HmacSHA256")`. The parser now reads a JCA
HMAC name. One label changed after a second read of the code: the line
`django tests/utils_tests/test_crypto.py:219` has `hashlib.pbkdf2_hmac` and `hashlib.sha256()`, and
only the hash call has a crypto block. tomcat `PEMFile.java:470` is now right: a switch sets the
name to DES, DESede or AES, and vet gives one asset with an unknown algorithm.

### E9

| Language | Occurrences | Need a key size or curve | Unknown parameter | Share of all | Share of those that need one | Unknown algorithm |
| --- | --- | --- | --- | --- | --- | --- |
| Go | 546 | 267 | 38 | 7.0 % | 14.2 % | 6 |
| Python | 252 | 95 | 65 | 25.8 % | 68.4 % | 4 |
| JavaScript, TypeScript | 57 | 21 | 1 | 1.8 % | 4.8 % | 4 |
| Java | 155 | 28 | 28 | 18.1 % | 100.0 % | 65 |
| Total | 1,010 | 411 | 132 | 13.1 % | 32.1 % | 79 |

Java gives each key size and curve in a second call, `initialize`, so vet knows none of them. A pyca
hash descriptor in a crypto call, as `hashes.SHA256()` in `hmac.HMAC`, is the hash of that call and
no occurrence of its own, so Python has 13 occurrences less than before. Most Python unknowns are a key size from a parameter or a field, as `key_size=self.size`.

### E4

31 of 31 repositories are equal: the two base runs, and the base against the head, for stdout, stderr
and the `plain`, `markdown`, `sarif`, `json` and `cyclonedx` reports.

### E10

Median of 3 runs, in seconds.

| Repository | Base | Head | Head `nist-ir-8547` | Head against base | `nist-ir-8547` against base |
| --- | --- | --- | --- | --- | --- |
| go/caddy | 3.14 | 3.24 | 3.31 | +3.3 % | +5.5 % |
| go/certificates | 4.02 | 4.17 | 3.99 | +3.8 % | -0.8 % |
| go/cfssl | 1.33 | 1.36 | 1.36 | +2.0 % | +2.0 % |
| go/dex | 3.47 | 3.90 | 3.69 | +12.2 % | +6.3 % |
| go/jwt | 0.27 | 0.30 | 0.27 | +11.3 % | -0.4 % |
| go/lego | 4.23 | 4.17 | 4.26 | -1.4 % | +0.7 % |
| go/minio | 7.85 | 7.68 | 7.87 | -2.2 % | +0.2 % |
| go/mkcert | 0.16 | 0.18 | 0.19 | +12.8 % | +15.2 % |
| java/commons-codec | 1.19 | 1.21 | 1.25 | +2.4 % | +5.3 % |
| java/java-jwt | 0.49 | 0.53 | 0.53 | +7.9 % | +7.5 % |
| java/jjwt | 0.81 | 0.83 | 0.86 | +3.1 % | +6.9 % |
| java/netty | 20.32 | 19.76 | 19.53 | -2.8 % | -3.9 % |
| java/shiro | 3.83 | 3.62 | 3.68 | -5.6 % | -3.9 % |
| java/spring-security | 13.12 | 13.32 | 13.50 | +1.5 % | +2.9 % |
| java/tomcat | 13.29 | 13.27 | 13.38 | -0.1 % | +0.7 % |
| js/feathers | 4.82 | 4.86 | 4.68 | +0.9 % | -2.9 % |
| js/jose | 1.14 | 1.20 | 1.17 | +4.9 % | +2.2 % |
| js/next-auth | 2.93 | 2.87 | 2.90 | -2.2 % | -1.0 % |
| js/node-jsonwebtoken | 0.38 | 0.39 | 0.39 | +1.8 % | +1.6 % |
| js/nodemailer | 2.90 | 2.96 | 2.75 | +2.0 % | -5.2 % |
| js/parse-server | 11.76 | 11.33 | 11.38 | -3.6 % | -3.2 % |
| js/session | 0.55 | 0.58 | 0.56 | +7.1 % | +2.6 % |
| js/uptime-kuma | 3.38 | 3.46 | 3.64 | +2.6 % | +7.9 % |
| python/authlib | 1.60 | 1.68 | 1.77 | +5.1 % | +10.7 % |
| python/certbot | 2.46 | 2.44 | 2.62 | -0.6 % | +6.8 % |
| python/community.crypto | 0.84 | 0.87 | 0.84 | +3.9 % | -0.6 % |
| python/django | 15.68 | 15.96 | 16.48 | +1.8 % | +5.1 % |
| python/mitmproxy | 42.49 | 42.81 | 42.67 | +0.8 % | +0.4 % |
| python/paramiko | 0.65 | 0.66 | 0.69 | +2.3 % | +7.1 % |
| python/pyjwt | 0.38 | 0.42 | 0.43 | +9.7 % | +11.8 % |
| python/python-jose | 0.30 | 0.31 | 0.32 | +1.6 % | +3.9 % |
| Sum | 169.77 | 170.35 | 170.95 | +0.3 % | +0.7 % |

No repository is slower by more than 25 % and 2 s. The largest step is `go/dex`, +0.43 s with no
profile.
