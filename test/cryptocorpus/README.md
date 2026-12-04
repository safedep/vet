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

Runs of 4 December 2026 on the corpus of `safedep/code` at `36a2ed7`. The base binary is `origin/v2`
at `c005ff7e`. The machine has 4 cores (`Intel(R) Xeon(R) Processor @ 2.10GHz`, a virtual machine),
15 GiB of memory, Linux 6.18 amd64 and go1.27.3.

### E7

| Language | Slots | Right | Wrong | Unknown | No asset | No name | Out of scope |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Go | 229 | 229 (100.0 %) | 0 | 0 | 0 | 0 | 135 |
| Python | 29 | 29 (100.0 %) | 0 | 0 | 0 | 2 | 94 |
| JavaScript, TypeScript | 49 | 48 (98.0 %) | 0 | 0 | 1 | 2 | 136 |
| Java | 79 | 77 (97.5 %) | 0 | 0 | 2 | 2 | 116 |
| Total | 386 | 383 (99.2 %) | 0 (0.0 %) | 0 | 3 | 6 | 481 |

The slots with no asset: `KeyFactory.getInstance("DSA")` and `("EC")` in netty `SslContext.java`
(the signature takes only the RSA names), and `crypto.createHmac('sha1', ...)` in parse-server
`OAuth1Client.js` (the call graph does not give the callee).

### E8

120 labels, all in the current pick.

| Language | Algorithm | Operation | Use | Status `nist-ir-8547` | Status `nsa-2026-12` |
| --- | --- | --- | --- | --- | --- |
| Go | 29/30 (96.7 %) | 30/30 (100.0 %) | 23/23 | 28/28 | 28/28 |
| Python | 29/30 (96.7 %) | 26/30 (86.7 %) | 22/22 | 26/26 | 26/26 |
| JavaScript, TypeScript | 29/30 (96.7 %) | 30/30 (100.0 %) | 22/22 | 28/28 | 28/28 |
| Java | 28/30 (93.3 %) | 30/30 (100.0 %) | 11/12 | 19/20 | 18/20 |
| Total | 115/120 (95.8 %) | 116/120 (96.7 %) | 78/79 (98.7 %) | 101/102 (99.0 %) | 100/102 (98.0 %) |

The labels that vet does not match:

| Site | Fact | Label | vet | Cause |
| --- | --- | --- | --- | --- |
| minio `internal/kms/secret-key.go:144` | algorithm | AES | none | `cipher.NewGCM(block)` takes the block of an `aes.NewCipher` call before it |
| authlib `_jwe_enc_cryptodome.py:50` | algorithm | XChaCha20-Poly1305 | none | The nonce length decides between ChaCha20-Poly1305 and XChaCha20-Poly1305 |
| parse-server `GridFSBucketAdapter.js:114` | algorithm | AES | none | The name is in `this._algorithm`, which the constructor sets |
| spring-security `RsaSecretEncryptor.java:184` | algorithm | RSA | none | The name comes from a method of an enum |
| tomcat `PEMFile.java:470` | algorithm, status | ? | 3DES, broken | A switch sets DES, DESede or AES. vet gives one asset for each name that the code can give |
| 4 Python sites | operation | sign, verify | none | `ec.ECDSA(...)` and `padding.PKCS1v15()` as arguments of `sign` and `verify` |
| netty `Digester.java:40` | use | not-security | security | The directory is `example`, and the rule names `examples` |
| spring-security `NimbusJwtEncoderDecoderTests.java:90` | status `nsa-2026-12` | not-approved | quantum-vulnerable | `initialize` on the next line sets the curve |

The first run gave the algorithm right on 113 of 120 labels. It showed that the parser
`algorithm-name` did not read `KeyGenerator.getInstance("HmacSHA256")`. The parser now reads a JCA
HMAC name. One label changed after a second read of the code: the line
`django tests/utils_tests/test_crypto.py:219` has `hashlib.pbkdf2_hmac` and `hashlib.sha256()`, and
only the hash call has a crypto block.

### E9

| Language | Occurrences | Need a key size or curve | Unknown parameter | Share of all | Share of those that need one | Unknown algorithm |
| --- | --- | --- | --- | --- | --- | --- |
| Go | 546 | 267 | 38 | 7.0 % | 14.2 % | 6 |
| Python | 267 | 95 | 65 | 24.3 % | 68.4 % | 3 |
| JavaScript, TypeScript | 57 | 21 | 1 | 1.8 % | 4.8 % | 5 |
| Java | 160 | 29 | 29 | 18.1 % | 100.0 % | 66 |
| Total | 1,030 | 412 | 133 | 12.9 % | 32.3 % | 80 |

Java gives each key size and curve in a second call, `initialize`, so vet knows none of them. Most
Python unknowns are a key size from a parameter or a field, as `key_size=self.size`. Phase 2 must
halve the total share.

### E4

31 of 31 repositories are equal: the two base runs, and the base against the head, for stdout, stderr
and the `plain`, `markdown`, `sarif`, `json` and `cyclonedx` reports.

### E10

Median of 3 runs, in seconds.

| Repository | Base | Head | Head `nist-ir-8547` | Head against base | `nist-ir-8547` against base |
| --- | --- | --- | --- | --- | --- |
| go/caddy | 3.34 | 3.50 | 3.43 | +4.5 % | +2.5 % |
| go/certificates | 4.16 | 4.28 | 4.26 | +3.0 % | +2.5 % |
| go/cfssl | 1.44 | 1.45 | 1.47 | +0.8 % | +1.7 % |
| go/dex | 3.90 | 3.92 | 4.17 | +0.5 % | +6.9 % |
| go/jwt | 0.28 | 0.28 | 0.35 | +0.4 % | +24.1 % |
| go/lego | 4.83 | 4.79 | 4.84 | -0.9 % | +0.2 % |
| go/minio | 8.96 | 8.94 | 9.11 | -0.2 % | +1.7 % |
| go/mkcert | 0.19 | 0.21 | 0.20 | +13.8 % | +7.4 % |
| java/commons-codec | 1.21 | 1.31 | 1.31 | +8.3 % | +8.1 % |
| java/java-jwt | 0.54 | 0.56 | 0.57 | +3.3 % | +5.4 % |
| java/jjwt | 1.00 | 1.01 | 1.01 | +1.4 % | +0.8 % |
| java/netty | 21.98 | 20.85 | 22.45 | -5.1 % | +2.2 % |
| java/shiro | 4.38 | 4.32 | 4.34 | -1.3 % | -0.8 % |
| java/spring-security | 14.65 | 16.37 | 15.23 | +11.7 % | +3.9 % |
| java/tomcat | 14.12 | 15.95 | 15.08 | +12.9 % | +6.8 % |
| js/feathers | 4.88 | 5.08 | 4.98 | +4.3 % | +2.1 % |
| js/jose | 1.32 | 1.30 | 1.27 | -1.9 % | -4.2 % |
| js/next-auth | 3.15 | 3.21 | 3.20 | +1.9 % | +1.5 % |
| js/node-jsonwebtoken | 0.44 | 0.47 | 0.47 | +6.8 % | +6.2 % |
| js/nodemailer | 3.13 | 3.51 | 3.18 | +12.2 % | +1.7 % |
| js/parse-server | 13.00 | 12.90 | 12.16 | -0.8 % | -6.4 % |
| js/session | 0.61 | 0.59 | 0.71 | -3.1 % | +16.7 % |
| js/uptime-kuma | 3.81 | 3.76 | 3.66 | -1.4 % | -4.0 % |
| python/authlib | 1.74 | 1.84 | 1.92 | +5.9 % | +10.7 % |
| python/certbot | 2.71 | 2.79 | 2.70 | +3.1 % | -0.1 % |
| python/community.crypto | 0.90 | 1.01 | 0.97 | +12.0 % | +7.3 % |
| python/django | 17.92 | 18.22 | 18.42 | +1.7 % | +2.8 % |
| python/mitmproxy | 43.79 | 44.35 | 45.65 | +1.3 % | +4.3 % |
| python/paramiko | 0.74 | 0.72 | 0.70 | -2.3 % | -4.9 % |
| python/pyjwt | 0.44 | 0.46 | 0.46 | +4.7 % | +4.3 % |
| python/python-jose | 0.36 | 0.34 | 0.34 | -6.0 % | -7.7 % |
| Sum | 183.93 | 188.33 | 188.62 | +2.4 % | +2.6 % |

No repository is slower by more than 25 % and 2 s. The largest step is `java/tomcat`, +1.83 s with no
profile.
