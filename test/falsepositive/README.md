# False-positive run

The false-positive run scans clean projects at fixed commits with the built-in extractors and
controls, and with no enricher. It also scans clean commits against their first parent, as a pull
request scan does. It fails on each finding of an attack control. It writes a table of the other
hidden-code and agent-config findings for each mode, so a reviewer sees the noise of a control that
warns.

```bash
go test -tags falsepositive -count=1 -timeout 50m ./test/falsepositive/
VET_FP_CACHE=/tmp/vet-fp VET_FP_REPORT=/tmp/vet-fp.md go test -tags falsepositive -count=1 ./test/falsepositive/
```

`VET_FP_CACHE` keeps the checkouts between runs. `VET_FP_REPORT` names a file for the table, and
`VET_FP_CRYPTO_REPORT` names a file for the table of the crypto run. The run
needs the network, so `go test ./...` does not run it. The workflow `false-positive.yml` runs it on a
pull request that changes a detection or the corpus, on dispatch and each week. It is advisory.
It is never a required check, so a red run does not block a merge.

## Rules

- [repos.yaml](repos.yaml) lists each project with a fixed commit and the detection that it stresses.
  Move a commit only in a change that records the table before and after.
- [changes.yaml](changes.yaml) lists clean commits for the pull request scans. Each one changes code
  that runs at build or test time. A control of pull request mode, such as `dynamic-code-added`,
  gives findings only in this table.
- A new detection with a risk of false positives starts as a control that warns. It becomes an attack
  control in a change that shows a clean run in its pull request.
- A pull request that changes a detection runs the workflow, and the run writes the table to its
  summary. The author reads the table and puts it in the pull request body. A detection outside the
  `paths` of the workflow runs it on dispatch.
- A finding on a clean project is a false positive until a reviewer shows that the file is malicious.
  Fix the detection, or add a near miss to the [evasion corpus](../evasion/README.md) and a narrower
  rule. Do not add a suppression to make the run pass.

## Crypto run

`TestCryptoFindings` scans each project of [crypto.yaml](crypto.yaml) with the `codeusage` enricher
and the `crypto` control, under the profiles `nist-ir-8547` and `nsa-2026-12`. Each project uses
crypto in its product code and its tests, two projects for each of Go, Python, JavaScript and Java.
The run also scans the commits of `changes` in `crypto.yaml` against their first parent, as a pull
request scan does. Its table has one row for each project, mode and profile: the crypto findings by
control id and status, the share of `info` findings, and the count of crypto occurrences with an
unknown key size or curve.

The run fails only on a crypto finding above `low` or with an attack. A crypto control warns. The
table is the evidence that a change needs before it raises the severity of a crypto finding.
