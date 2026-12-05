---
name: vet-crypto-signature
description: Use when someone asks you to make vet detect a new crypto API, to read a key size,
  curve, hash or mode that vet misses, or to add or change a crypto rule after an advisory or a
  NIST publication. The skill changes signature YAML, fixtures and rule rows, and runs the tests
  that hold them. It never writes a rule from memory.
---

# Add a crypto API or a crypto rule to vet

vet finds crypto in the code with signatures of the `codeusage` enricher. A signature with a
`crypto` block gives crypto assets: an algorithm with its parameter, hash, mode, padding and
operation. A crypto profile of `internal/crypto/rules` judges each asset. Read
[CONTRIBUTING-DETECTIONS.md](../../../CONTRIBUTING-DETECTIONS.md#crypto-apis),
[docs/crypto-rules.md](../../../docs/crypto-rules.md) and the Crypto section of
[docs/glossary.md](../../../docs/glossary.md) first.

## Rules for you

- Use the canonical names of `internal/crypto/names`. Add a spelling to its tables only when the
  library spells a name in a new way. Never add a near name.
- A default scan, with no crypto profile, must not change. A call that takes the algorithm by name
  from a variable goes in a signature with the tag `profile-only`.
- Never write a crypto rule from memory. Open the primary source, copy the sentence that states the
  status, and cite it. If you cannot open the source, stop and tell the user.
- A crypto finding stays `low` or `info`. Do not raise a severity in the same change.

## Flow 1: add a crypto API

1. Find the family file in `internal/plugins/enrichers/codeusage/signatures/cryptography/`, as
   `hashing.yaml`, `mac.yaml`, `ciphers.yaml` or `asymmetric.yaml`. Add the condition of the call
   with its `crypto` block, as the contributing guide shows. Put a fixed value in the block, and a
   slot (`key_size`, `curve_arg`, `hash_arg`, `mode_arg` or `parse`) for a value from an argument.
   Add `descriptor: true` to a call that makes a hash object for another crypto call, as
   `hashes.SHA256()` or `new SHA256Digest()`.
2. Add one call for each language to a fixture in `codeusage/testdata/crypto/`, with a `want`
   comment that states the whole asset, as `# want: RSA 2048 keygen`. Write `?` for a value that the
   call does not give.
3. Run `go test ./internal/plugins/enrichers/codeusage/ -count=1`, then `make check`.
4. Check the output on a small project: `vet scan . --preset cbom` prints the crypto table, and
   `vet report capability list --tag cryptography` lists each call with its facts.
5. Run `TestMeasure` and `TestDefaultScanIsUnchanged` of `test/cryptocorpus` when the corpus is
   available, as its README says. Put the new numbers in that README. A new block can move the pick
   of the hand labels: label the new sites from the code, not from the output of vet.

## Flow 2: add or change a crypto rule after an advisory

1. Open the advisory or the NIST page. Find the sentence that states the status of the algorithm,
   key size, curve or hash.
2. Add or change the row in the YAML file of the source in `internal/crypto/rules`: `classical.yaml`
   for a classical break, `ir8547.yaml` for NIST IR 8547, or a new file for a new source. A row of an
   NSA advisory has a `quote` that is a substring of the text in `internal/crypto/rules/testdata` and
   a `page`. A new profile goes in `profiles.yaml` with its base.
3. Add a case to `TestJudge` in `internal/crypto/rules/rules_test.go`.
4. Raise `Version` in `internal/crypto/rules/version.go`. Run
   `go test ./internal/crypto/rules/ -run TestRulesVersionMatchesTheData`, and add the row that it
   prints to `Hashes`.
5. Run `make golden` and read the diff of `docs/crypto-rules.md`. Then run `make check`.
6. Run `TestMeasure` of `test/cryptocorpus`. Update the status of each hand label that the rule
   matches, and the numbers in its README.
7. Tell the user the rule id, the source, the quote, and the statuses that change.
