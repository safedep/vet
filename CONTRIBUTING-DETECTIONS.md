# Contribute a detection

The unit of a detection contribution is a technique, not an indicator. A technique is a Go detector,
the MITRE ATT&CK ids that it maps to, and the evasion cases that it must catch. vet does not take a
list of string signatures, such as a campaign marker or a hash, because an attacker changes them in
one release.

## Steps

1. **Write the detector.** Add a control to a control plugin under `internal/plugins/controls/`, or a
   new plugin. Read the shape of the file, not one string of one sample. Describe the control in
   `Controls()`. A new detection starts as a control that warns. It has no `Attack: true`.
2. **Add the evasion cases.** Add cases to a group of [test/evasion/cases](test/evasion/cases), or start
   a group. Add the hits that the detector must catch, and the shapes that an attacker can change to
   get past it. Add near misses too. A near miss is a clean file that looks like the attack and gives no attack finding.
   [test/evasion/README.md](test/evasion/README.md) has the case format.
3. **Register the technique.** Add a `Technique` to [internal/technique](internal/technique) with its
   name, its MITRE ATT&CK ids and its corpus groups. Name it in the `Technique` field of the control
   info.
4. **Run the checks.** Run `make check`. `TestTechniqueRegistry` fails when the technique has no ATT&CK
   id, no case that it must catch, or no near miss. `TestEvasionCorpus` fails when a case that passed
   starts to fail. Run `make golden` and commit the diff of `test/evasion/coverage.md` and
   `docs/controls.md`.
5. **Read the false-positive run.** The pull request runs the
   [false-positive run](test/falsepositive/README.md) on clean projects. It is advisory. Put its
   table in the pull request body. A detection outside the `paths` of `false-positive.yml` needs its
   folder in that list. A control becomes an attack control, with `Attack: true`, only in
   a change that shows a clean run.

## Crypto APIs

A crypto API is a risk, not an attack, so a signature with a crypto block is the right tool. A new
crypto API needs one signature entry and one fixture line, and no Go code in the common case.

1. Open the family file, as
   `internal/plugins/enrichers/codeusage/signatures/cryptography/asymmetric.yaml`. Add the
   condition. Add a `crypto` block to the condition, or to the signature as the default of each
   condition:

   ```yaml
   - type: call
     value: "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key"
     crypto: {operation: keygen, key_size: {index: 1, keyword: key_size}}
   ```

   The fields are `algorithm`, `operation`, `hash`, `mode`, `padding`, `curve`, the slots
   `key_size`, `curve_arg`, `hash_arg` and `mode_arg`, `parse` (with the parser `jca-transformation`,
   `jca-signature`, `jca-mac`, `openssl-cipher`, `forge-cipher`, `hash-name` or `algorithm-name`),
   `not_security`, `ca`, `skip` and `descriptor`. A slot is `{index: N, keyword: NAME, property: NAME}` or `{field: NAME}`. Each
   name must be a canonical name of `internal/crypto/names`. `algorithm: unknown` says that the
   call form does not tell the algorithm. Leave `operation` out when the call cannot tell it, as
   `Cipher.getInstance` cannot tell encrypt from decrypt. A parser with a default algorithm needs
   an `args` check of the parsed argument. `descriptor: true` marks a call that makes a hash object,
   as pyca `hashes.SHA1()`. When a call with an asset takes it as an argument, the hash object gives
   that asset its hash and gives no asset of its own.

   A signature with the tag `profile-only` matches only when the scan has a crypto profile. Use it
   for a call that takes the algorithm by name, as `MessageDigest.getInstance(alg)`, so that a
   default scan does not change. The signatures of `byname.yaml` are of this kind. A signature with
   the tag `marker-only` gives no capability. Its `ca` block marks the function of the call, so a
   key that the same function makes is a root key, as in `markers.yaml`.
2. Add one call for each language to a fixture in `codeusage/testdata/crypto/`, with a `want`
   comment that states the asset: `want: <algorithm> <parameter> <operation>`, then `root` and
   `hash=`, `mode=` and `padding=` when the asset has them. Write `?` for an unknown value. The test
   compares the whole asset, so state each field that the asset has. Separate two assets of one
   line with `; want:`. `want: none` says that the line gives no asset. Put a new call form in an
   `assets` fixture. The other fixtures hold the capabilities of the v2 golden file.

   ```python
   rsa.generate_private_key(public_exponent=65537, key_size=2048)  # want: RSA 2048 keygen
   rsa.generate_private_key(65537, key_size)  # want: RSA ? keygen
   hmac.new(key, msg, hashlib.sha256)  # want: HMAC ? mac hash=SHA-256
   ```

3. Run `make check`. It fails when a signature with a crypto block has no want line in Python, Go,
   JavaScript or Java, when a name is not canonical, or when an algorithm has no crypto rule in
   `nist-ir-8547`. A new crypto rule follows [docs/crypto-rules.md](docs/crypto-rules.md).
4. Run the crypto corpus harness, `TestMeasure` and `TestDefaultScanIsUnchanged` of
   [test/cryptocorpus](test/cryptocorpus/README.md), and put the numbers in its README. A new block
   can move the pick of the hand labels: label the new sites from the code. The false-positive run
   of the pull request writes the table of the crypto run. Read it before you raise a severity.

## Model checks

A model check is one file in `internal/plugins/internal/modelfile/checks` and one entry in the list of
its family. It gives signals with a grade and a proof, and the `model` control sets the severity.
Each model control warns. Its technique stays in `check.Info.Technique` until a false-positive run
makes it an attack control. Test a check with `checktest` table cases, a hit and a near miss for each
shape.

The pickle lists are in `checks/pickle_globals.go`.

- An entry of `pickleAllowed` is an exact module and name, such as `torch._utils._rebuild_tensor_v2`.
  vet never matches it by a prefix, because protocol 4 walks a dotted name: the name
  `_rebuild_tensor_v2.__globals__` must not get the trust of the function.
- Add a framework module to `pickleFrameworks` only for its classes. vet matches a name of one
  segment in CapWords there. Never put a function in a framework prefix: a framework has loaders,
  such as `ultralytics.nn.tasks.attempt_load_weights`. Add a function that rebuilds a value as an
  exact entry of `pickleAllowed`.
- Add an entry of the picklescan denylist to `pickleDenied` only when the strong set does not cover
  it. Name the picklescan commit, and add a row to `deniedCases`.
- A change to a list fails `TestPickleGlobalsHash`. Raise `pickleGlobalsVersion` and add its row to
  `pickleGlobalsHashes`.
- Add the globals of a real model that must stay clean as a near-miss row of
  `TestUnsafePickleNearMisses`, with `checktest.Pickle`. Commit the globals, never the file.

The template rules are in `checks/template_rules.go`.

- Each shape of the shell, directive and placeholder rules is a named alternative. A new
  alternative needs a hit and a near miss in `template_alternatives_test.go`.
- Add a host to `listedHosts` only when real templates of the corpus link to it, such as a model
  card host.
- Add a directive phrase only when no benign template of the corpus holds it outside the known
  sentences.
- A change to `sentences` or `sentenceHash` changes each known sentence. Raise `sentenceNormalizer`,
  pin its hash in `TestSentenceHashIsStable`, and write `known_sentences.txt` again with
  `UPDATE_GOLDEN=1`.
- A change to a rule needs a new run on the template corpus. Set `VET_MODEL_TEMPLATE_CORPUS` to the
  folder of `corpus.jsonl` and `holdout.jsonl`, run `TestTemplateCorpus` and
  `TestLicensedNearMisses` with `-v`, and put the false-positive counts of the tuning and the
  held-out templates in the commit body. vet does not commit the corpus, because its templates come
  under many licenses.

A new ggml type goes in `blockSize` in `view/gguf/gguf.go`, with the items and the bytes of one block
from `ggml.c`. A type that the table does not have stops the read of the file.

## Rules for fixtures

- Use synthetic fixtures only. Do not copy a live payload. Use a host such as
  `https://x.example/...` and a payload such as `console.log(1)`.
- A fixture that holds a credential URL uses the password `***` or a `$VAR`, or has the tag
  `trufflehog:ignore` on its line. The secret scan of a pull request skips these, and
  `TestRepoHoldsNoCredentialURL` fails on any other. A reserved host such as `example.com` does
  not stop the secret scan.
- A fixture with a known vulnerable lockfile in `test/extraction/corpus` ends in `.fixture`, so
  that the GitHub dependency graph does not read it.

## Out of scope

- vet does not load a detector at run time. A technique is Go code in the binary.
- A policy rule tunes a finding by its control id, family or severity. A technique needs no policy
  option of its own.
