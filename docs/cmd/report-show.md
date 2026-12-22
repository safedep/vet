# vet report show

Render a saved report.

## Synopsis

```text
vet report show [ID|FILE] [--fail-on SEVERITY|attacks] [--policy FILE|NAME] [--report FORMAT=PATH]...
                [--all] [--state-dir DIR]
                [-o table|plain|json|jsonl|sarif|markdown|cyclonedx|gitlab|bitbucket]
```

## Description

`vet report show` renders a saved scan in any `-o` format, and writes `--report` files, with no new
scan and no call to SafeDep, unless `--report cloud` sends the report. The default is the last
completed scan of the current directory. When the current directory has no scan, vet looks at each
parent directory in turn, as git looks for `.git`.

The argument names another report:

| Argument | Report |
| --- | --- |
| `last` | The last completed scan of the current directory. This is the default. |
| A scan id, or a unique prefix of it | That scan. `vet report list --all-targets` lists the ids. |
| A file | A report that `vet scan -o json` or `-o jsonl` wrote, or a scan file (`.db`). |

`--fail-on` and `--policy` apply a new gate to the saved report. This tests a policy against a scan
before you use it in CI. The `policy.fail_on` and `policy.file` config keys apply too, as in
`vet scan`. The saved scan does not change. The exit code follows the gate of the rendered report. `--policy` takes a
file, a directory or a policy NAME, as in `vet scan`.

`--report cloud` sends the saved report to SafeDep Cloud, as `vet scan --report cloud` does. Use it
when the upload of a scan failed. The report keeps the gate of its scan, so vet refuses
`--fail-on` and `--policy` with exit code 2, and does not apply the `policy` config keys. SafeDep
Cloud stores one report for each scan id. When it already has the report, vet prints the scan URL and
sends nothing new.

The table shows the ten most severe rows. A row holds one finding, or the vulnerabilities of one
package. `--all` shows each finding on its own row, with no row limit. The ID column holds a short id
that `vet report finding show` accepts.

## Examples

```text
vet report show
vet report show last -o json
vet report show 3f2a --report sarif=vet.sarif
vet report show --policy vet-policy.yml
vet report show --policy default
vet report show vet.json -o markdown
vet report show 3f2a --report cloud
```

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | vet rendered the report, and its gate passed or no gate is set. |
| 1 | The gate of the rendered report failed. |
| 2 | No scan matches the argument, or a flag or the policy is not valid. `--report cloud` cannot send: see [`vet scan`](scan.md). |
| 3 | vet could not read the saved scan or write a report file, or a required upload failed. |
