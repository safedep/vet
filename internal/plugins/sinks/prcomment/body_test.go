package prcomment

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/internal/golden"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/plugin/plugintest"
	"github.com/safedep/vet/v2/report"
)

var testLinks = links{
	Server: "https://github.com", Repository: "acme/app",
	Head: "2222222222222222222222222222222222222222", Run: "https://github.com/acme/app/actions/runs/99",
}

// pullRequest is the sample report in pull request mode with a failed
// attacks gate.
func pullRequest(gate report.GateOutcome) *plugintest.MemState {
	s := plugintest.SampleReport()
	h := *s.Header()
	h.Scan.Mode, h.Scan.BaseRef = report.ScanModeDelta, "origin/main"
	h.Tool.Version = "2.0.0-alpha.20261005063951"
	s.HeaderValue = &h
	for _, p := range s.ManifestList[0].Packages {
		p.Change = model.ChangeAdded
	}
	for _, f := range s.FindingList {
		f.Change = model.ChangeAdded
	}
	s.FindingList[0].Remediation.Command = "npm uninstall evil-colors"
	tr := *s.Trailer()
	tr.Gate = report.Gate{Outcome: gate}
	if gate == report.GateFail {
		tr.Gate.FailOn = report.FailOnAttacks
		tr.Gate.FindingIDs = []string{s.FindingList[0].ID}
	}
	s.TrailerValue = &tr
	return s
}

func newInput(t *testing.T, r plugin.Report) *input {
	t.Helper()
	return newInputWith(t, r, nil)
}

func newInputWith(t *testing.T, r plugin.Report, cfg plugin.MapConfig) *input {
	t.Helper()
	sink, err := New(cfg)
	require.NoError(t, err)
	c, err := sink.(*Sink).input(context.Background(), r)
	require.NoError(t, err)
	c.links = testLinks
	return c
}

func TestBodyGolden(t *testing.T) {
	cases := map[string]func(t *testing.T) *input{
		"blocked": func(t *testing.T) *input { return newInput(t, pullRequest(report.GateFail)) },
		"after-fix": func(t *testing.T) *input {
			s := pullRequest(report.GatePass)
			fixed := s.FindingList[0].ID
			s.FindingList = s.FindingList[1:]
			s.DiagnosticList = nil
			c := newInput(t, s)
			c.old = &state{Version: stateVersion, Findings: []string{fixed, s.FindingList[0].ID}}
			return c
		},
		"observe": func(t *testing.T) *input { return newInput(t, pullRequest(report.GateNone)) },
		"diagnostics": func(t *testing.T) *input {
			return newInputWith(t, pullRequest(report.GateFail), plugin.MapConfig{"diagnostics": true})
		},
		"clean-receipt": func(t *testing.T) *input {
			s := pullRequest(report.GatePass)
			s.FindingList, s.DiagnosticList = nil, nil
			return newInput(t, s)
		},
		"fork": func(t *testing.T) *input {
			c := newInput(t, pullRequest(report.GateFail))
			c.via = "Posted by the SafeDep comment proxy, because the workflow token of a fork cannot write comments."
			return c
		},
		"policy-edited": func(t *testing.T) *input {
			s := pullRequest(report.GateFail)
			s.TrailerValue.Gate.Policy = "origin/main:.github/vet/policy.yml"
			s.TrailerValue.Gate.PolicyChanged = true
			return newInput(t, s)
		},
		"upgrade": upgradeInput,
		"plain-dialect": func(t *testing.T) *input {
			c := newInput(t, pullRequest(report.GateFail))
			c.dialect = dialect{}
			return c
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			golden.Assert(t, filepath.Join("testdata", name+".md"), []byte(build(t).body()))
		})
	}
}

func TestNote(t *testing.T) {
	invalid := &report.Diagnostic{Level: report.DiagnosticWarning, Code: report.CodeBasePolicyInvalid, Component: "policy", Message: "does not load"}
	cases := []struct {
		name   string
		policy string
		diags  []*report.Diagnostic
		want   string
	}{
		{name: "the change adds a policy", want: "This change adds a policy."},
		{name: "the change edits a policy", policy: "origin/main:p.yml", want: "The gate uses `origin/main:p.yml`."},
		{name: "the base policy does not load", diags: []*report.Diagnostic{invalid}, want: "The policy of the base branch does not load"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := pullRequest(report.GatePass)
			s.DiagnosticList = tc.diags
			s.TrailerValue.Gate.Policy = tc.policy
			s.TrailerValue.Gate.PolicyChanged = true
			var b strings.Builder
			newInput(t, s).note(&b)
			assert.Contains(t, b.String(), "[!NOTE]")
			assert.Contains(t, b.String(), tc.want)
		})
	}
}

// The warning names only what can hide a finding of the change.
func TestWarning(t *testing.T) {
	parse := func(change model.Change) *report.Diagnostic {
		return &report.Diagnostic{Level: report.DiagnosticWarning, Code: report.CodeExtractFailed, Component: "extract", Message: "package-lock.json: bad JSON", Change: change}
	}
	enricher := &report.Diagnostic{Level: report.DiagnosticError, Code: report.CodeEnrichFailed, Component: "insights", Message: "timeout"}
	kept := &report.Diagnostic{
		Level: report.DiagnosticWarning, Code: report.CodeEnrichNotSent, Component: "insights",
		Message: "vet does not send the names of huggingface packages to SafeDep, so SafeDep Insights did not check them.",
	}
	lfs := func(change model.Change) *report.Diagnostic {
		return &report.Diagnostic{
			Level: report.DiagnosticWarning, Code: report.CodeModelLFSPointer, Component: "extract", Change: change,
			Message: "vet checked no model bytes for a Git LFS pointer in place of a model file. Run git lfs pull before the scan",
		}
	}
	const runAgain, fixFiles = "Run the job again before you merge.", "Fix the files before you merge."
	const fetch = "Run `git lfs pull` in the job before the scan."
	const notChecked = "SafeDep does not check some packages yet, so vet did not send their names."
	cases := []struct {
		name     string
		diags    []*report.Diagnostic
		want     []string
		wantNone bool
	}{
		{name: "a parse error of a file that the change keeps", diags: []*report.Diagnostic{parse(model.ChangeUnchanged)}, wantNone: true},
		{name: "notes that hide no finding", wantNone: true, diags: []*report.Diagnostic{
			{Code: report.CodeUnknownEcosystem, Component: "extract", Message: "no data for conan"},
			{Code: report.CodeDeltaFailed, Component: "delta", Message: "read the base of package-lock.json"},
		}},
		{name: "a parse error of a file that the change edits", diags: []*report.Diagnostic{parse(model.ChangeModified)}, want: []string{fixFiles, "package-lock.json: bad JSON"}},
		{name: "a parse error outside pull request mode", diags: []*report.Diagnostic{parse(model.ChangeNone)}, want: []string{fixFiles}},
		{name: "an enricher failure", diags: []*report.Diagnostic{enricher}, want: []string{runAgain, "`insights`: timeout"}},
		{name: "both kinds", diags: []*report.Diagnostic{parse(model.ChangeAdded), enricher}, want: []string{runAgain, fixFiles}},
		{name: "a model pointer that the change adds", diags: []*report.Diagnostic{lfs(model.ChangeAdded)}, want: []string{fetch, "`extract`: vet checked no model bytes for a Git LFS pointer"}},
		{name: "a model pointer that the change edits", diags: []*report.Diagnostic{lfs(model.ChangeModified)}, want: []string{fetch}},
		{name: "a model pointer that the change keeps", diags: []*report.Diagnostic{lfs(model.ChangeUnchanged)}, wantNone: true},
		{name: "a package that vet keeps on the machine", diags: []*report.Diagnostic{kept}, want: []string{notChecked, "`insights`: vet does not send the names of huggingface packages to SafeDep"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := pullRequest(report.GatePass)
			s.DiagnosticList = tc.diags
			var b strings.Builder
			newInputWith(t, s, plugin.MapConfig{"diagnostics": true}).warning(&b)
			if tc.wantNone {
				assert.Empty(t, b.String())
				return
			}
			assert.Contains(t, b.String(), "[!WARNING]")
			for _, w := range tc.want {
				assert.Contains(t, b.String(), w)
			}
			if !slices.Contains(tc.want, runAgain) {
				assert.NotContains(t, b.String(), runAgain)
			}
		})
	}
}

// The comment shows the diagnostics only when the diagnostics option is on.
// The terminal view and the report keep them.
func TestDiagnosticsOption(t *testing.T) {
	const box, resolved = "[!WARNING]", "so a finding can show as resolved"
	cases := []struct {
		name string
		cfg  plugin.MapConfig
		want bool
	}{
		{name: "the default hides the diagnostics"},
		{name: "false hides the diagnostics", cfg: plugin.MapConfig{"diagnostics": false}},
		{name: "true shows the diagnostics", cfg: plugin.MapConfig{"diagnostics": true}, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := pullRequest(report.GatePass)
			fixed := s.FindingList[0].ID
			s.FindingList = s.FindingList[1:]
			c := newInputWith(t, s, tc.cfg)
			c.old = &state{Version: stateVersion, Findings: []string{fixed, s.FindingList[0].ID}}
			body := c.body()
			require.Contains(t, body, "**Since the last push:** 1 resolved")
			if tc.want {
				assert.Contains(t, body, box)
				assert.Contains(t, body, "Some checks did not complete")
				assert.Contains(t, body, resolved)
				return
			}
			assert.NotContains(t, body, box)
			assert.NotContains(t, body, "did not complete")
			assert.NotContains(t, body, resolved)
		})
	}
}

func TestBodyCutsToSize(t *testing.T) {
	s := pullRequest(report.GateFail)
	pad := s.ManifestList[0].Packages[1]
	long := strings.Repeat("A long advisory text. ", 45)
	var failed []string
	for i := range 450 {
		sev := finding.SeverityHigh
		if i%3 == 0 {
			sev = finding.SeverityMedium
		}
		f := finding.ForPackage(finding.Meta{
			ControlID: "vulnerability", Family: finding.FamilyVulnerability, Severity: sev,
			Title: fmt.Sprintf("GHSA-%04d", i), Description: long,
		}, "package-lock.json", pad, finding.Key{Discriminator: fmt.Sprintf("GHSA-%04d", i)})
		s.FindingList = append(s.FindingList, &f)
		if i%2 == 0 {
			failed = append(failed, f.ID)
		}
	}
	s.TrailerValue.Gate.FindingIDs = append(s.TrailerValue.Gate.FindingIDs, failed...)

	body := newInput(t, s).body()
	assert.LessOrEqual(t, utf8.RuneCountInString(body), maxComment)
	human := machineBlocks.ReplaceAllString(body, "")
	assert.LessOrEqual(t, utf8.RuneCountInString(human), maxBody, "the state block and the agent block count only against the GitHub limit")
	assert.Contains(t, body, "more in the full report")
	assert.Contains(t, body, stateOpen, "the next run keeps its baseline")
	assert.True(t, strings.HasPrefix(body, markerOf("")), "the marker stays")
}

var machineBlocks = regexp.MustCompile(`(?ms)^<details><summary>For AI agents</summary>.*?^</details>\n\n|^<!-- vet:state .*?-->\n`)

// A scan with hundreds of findings keeps its lines and its state block, as
// the review of a real scan of 289 findings showed.
func TestLargeScanKeepsItsLines(t *testing.T) {
	s := pullRequest(report.GatePass)
	pad := s.ManifestList[0].Packages[1]
	for i := range 300 {
		f := finding.ForPackage(finding.Meta{
			ControlID: "scorecard-low", Family: finding.FamilyHygiene, Severity: finding.SeverityInfo,
			Title: fmt.Sprintf("score %d", i),
		}, "package-lock.json", pad, finding.Key{Discriminator: fmt.Sprintf("s-%d", i)})
		s.FindingList = append(s.FindingList, &f)
	}
	body := newInput(t, s).body()
	assert.Contains(t, body, stateOpen)
	assert.Contains(t, body, "**Low OpenSSF Scorecard**")
	assert.Contains(t, body, "For AI agents")
}

func TestUntrustedTextIsBounded(t *testing.T) {
	s := pullRequest(report.GateFail)
	huge := strings.Repeat("x", 100000)
	s.FindingList[0].Title = huge
	s.FindingList[0].Description = huge
	s.FindingList[0].Subject.Package.RawName = huge
	body := newInput(t, s).body()
	assert.Less(t, utf8.RuneCountInString(body), 20000, "a single finding cannot fill the comment")
}

func TestKeyedMarker(t *testing.T) {
	assert.Equal(t, "<!-- vet:pr-comment v1 -->", markerOf(""))
	assert.Equal(t, "<!-- vet:pr-comment v1 api -->", markerOf("api"))
	_, err := New(plugin.MapConfig{"key": "a b"})
	assert.ErrorContains(t, err, "key must hold only")
}

func TestWrite(t *testing.T) {
	sink, err := New(plugin.MapConfig{"create": "findings"})
	require.NoError(t, err)
	sink.(*Sink).getenv = func(string) string { return "" }
	var b bytes.Buffer
	require.NoError(t, sink.Write(context.Background(), pullRequest(report.GateFail), &b))
	assert.True(t, strings.HasPrefix(b.String(), markerOf("")))
	assert.Contains(t, b.String(), "`package-lock.json:42`", "no CI, so no file link")

	_, err = New(plugin.MapConfig{"create": "always"})
	assert.ErrorContains(t, err, "create must be changes or findings")
}

func TestTargetPrefix(t *testing.T) {
	ws := t.TempDir()
	cases := []struct {
		target, prefix string
		noFiles        bool
	}{
		{target: ws},
		{target: filepath.Join(ws, "svc", "api"), prefix: "svc/api/"},
		{target: t.TempDir(), noFiles: true},
	}
	for _, tc := range cases {
		prefix, noFiles := targetPrefix(ws, tc.target)
		assert.Equal(t, tc.prefix, prefix, tc.target)
		assert.Equal(t, tc.noFiles, noFiles, tc.target)
	}
	_, noFiles := targetPrefix("", ws)
	assert.True(t, noFiles, "no workspace, no file links")
}

func TestProgressKeepsTheBaselineOnARerun(t *testing.T) {
	s := pullRequest(report.GatePass)
	s.DiagnosticList = nil
	open := s.FindingList[1].ID
	c := newInput(t, s)
	gone := "f-0000000000000001"
	c.old = &state{Version: stateVersion, HeadSHA: testLinks.Head, Findings: []string{open}, Since: []string{gone, open}}
	body := c.body()
	assert.Contains(t, body, "**Since the last push:** 1 resolved", "a re-run of the same head compares with the push before it")
	st, ok := decodeState(body)
	require.True(t, ok)
	assert.Equal(t, []string{gone, open}, st.Since)
}

// The "Wrong result?" link fills the issue form by its field ids. A
// renamed field would leave the form empty.
func TestFormURLMatchesTheIssueForm(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "..", ".github", "ISSUE_TEMPLATE", formFile))
	require.NoError(t, err)
	var form struct {
		Body []struct {
			ID string `yaml:"id"`
		} `yaml:"body"`
	}
	require.NoError(t, yaml.Unmarshal(data, &form))
	var ids []string
	for _, field := range form.Body {
		ids = append(ids, field.ID)
	}

	s := pullRequest(report.GateFail)
	u, err := url.Parse(newInput(t, s).formURL(s.FindingList[0]))
	require.NoError(t, err)
	q := u.Query()
	assert.Equal(t, formFile, q.Get("template"))
	q.Del("template")
	require.NotEmpty(t, q)
	for key := range q {
		assert.Contains(t, ids, key)
	}
}

// A re-run of the first run of a head has no push to compare with.
func TestProgressOfARerunOfTheFirstRun(t *testing.T) {
	s := pullRequest(report.GatePass)
	first := newInput(t, s)
	st, ok := decodeState(first.body())
	require.True(t, ok)
	assert.True(t, st.First)

	rerun := newInput(t, s)
	rerun.old = &st
	body := rerun.body()
	assert.NotContains(t, body, "Since the last push")
	again, ok := decodeState(body)
	require.True(t, ok)
	assert.True(t, again.First, "the next run of the head still has no push before it")
}

func TestNoteOfAFirstPolicy(t *testing.T) {
	s := pullRequest(report.GatePass)
	tr := *s.Trailer()
	tr.Gate.PolicyChanged = true
	s.TrailerValue = &tr
	assert.Contains(t, newInput(t, s).body(), "This change adds a policy. The base branch has no policy, so the gate applies none.")
}

func TestCardsOfAPackageWithAnAttack(t *testing.T) {
	s := pullRequest(report.GateFail)
	evil := s.FindingList[0]
	evil.Gate = &finding.GateRecord{Action: finding.GateActionFail, FailOn: string(report.FailOnAttacks)}
	cooldown := *evil
	cooldown.ID, cooldown.ControlID, cooldown.Family, cooldown.Severity, cooldown.Attack = "f-1111111111111111", "dependency-cooldown", finding.FamilyCooldown, finding.SeverityHigh, nil
	cooldown.Title, cooldown.Description, cooldown.Evidence = "Version inside the cooldown window", "", nil
	cooldown.Remediation = &finding.Remediation{Summary: "Remove evil-colors."}
	cooldown.Gate = &finding.GateRecord{Action: finding.GateActionFail, Rules: []string{"critical-or-high"}, Help: "Wait, or suppress the finding.", Link: "javascript:alert(1)"}
	s.FindingList = append(s.FindingList, &cooldown)
	tr := *s.Trailer()
	tr.Gate.FindingIDs = append(tr.Gate.FindingIDs, cooldown.ID)
	s.TrailerValue = &tr

	c := newInput(t, s)
	c.dialect = dialect{}
	body := c.body()
	assert.Contains(t, body, "### vet: 2 causes block this pull request", "the attack does not fold into a group with the same fix")
	assert.Contains(t, body, "`npm/evil-colors@1.4.1`: **Malicious package** (`critical`)")
	assert.Contains(t, body, "`npm/evil-colors@1.4.1`: **Version inside the cooldown window** (`cooldown`)")
	assert.Less(t, strings.Index(body, "**Malicious package**"), strings.Index(body, "**Version inside the cooldown window**"), "the attack comes first")
	assert.Contains(t, body, "**Next step:** `npm/evil-colors@1.4.1` in [`package-lock.json:42`]")
	assert.Contains(t, body, "**Blocked by:** --fail-on attacks")
	assert.Contains(t, body, "**Blocked by:** policy rule critical-or-high")
	assert.Contains(t, body, "**Policy help:** Wait, or suppress the finding.\n")
	assert.NotContains(t, body, "javascript:", "the comment drops a link that is not http or https")
}

func TestPolicyURL(t *testing.T) {
	cases := []struct{ policy, want string }{
		{"1c8a58d:.github/vet/policy.yml", "https://github.com/acme/app/blob/1c8a58d/.github/vet/policy.yml"},
		{"origin/main:.github/vet/policy.yml", "https://github.com/acme/app/blob/main/.github/vet/policy.yml"},
		{"origin/main:vet/a.yml, origin/main:vet/b.yml", ""},
		{"/home/runner/policy.yml", ""},
		{"origin/main:../policy.yml", ""},
		{"", ""},
	}
	for _, tc := range cases {
		s := pullRequest(report.GateFail)
		s.TrailerValue.Gate.Policy = tc.policy
		assert.Equal(t, tc.want, newInput(t, s).policyURL(), tc.policy)
	}
}

func TestPolicyHelpThatRepeatsTheFix(t *testing.T) {
	s := pullRequest(report.GateFail)
	f := s.FindingList[0]
	f.Gate = &finding.GateRecord{Action: finding.GateActionFail, Rules: []string{"r"}, Help: f.Remediation.Summary}
	assert.NotContains(t, newInput(t, s).body(), "**Policy help:**")
	f.Gate.Help = "Ask the security team."
	assert.Contains(t, newInput(t, s).body(), "**Policy help:** Ask the security team.")
}

// The upgrade report is a real pull request that got a 21,000 character
// comment with 15 cards for one cause.
func TestUpgradeComment(t *testing.T) {
	body := newInput(t, plugintest.UpgradeReport()).body()
	assert.LessOrEqual(t, utf8.RuneCountInString(body), 6500)
	assert.LessOrEqual(t, utf8.RuneCountInString(visible(body)), maxVisible)
	assert.NotContains(t, body, "\u200b", "a package name copies as it is")

	lines := strings.Split(body, "\n")
	assert.Equal(t, "### vet: 1 cause blocks this pull request", lines[1])
	assert.True(t, strings.HasPrefix(lines[3], "**Next step:** `npm/pnpm@12.15.0` and 14 more in [`package.json:119`]"), lines[3])
	assert.Contains(t, lines[3], `Keep "packageManager" at pnpm@12.8.2 in package.json`)
	assert.Contains(t, lines[3], "Or wait until 2026-10-23 11:17 UTC, then run the job again.", "the group waits for its last package")
	assert.Equal(t, 1, strings.Count(body, "[About this control]"), "one card")
	assert.NotContains(t, lines[5], ".github/vet/policy.yml", "the status line has no policy path")
}

// The closed list says how many findings it cuts, also when the cut falls
// inside the last control.
func TestDetailsCountsTheCut(t *testing.T) {
	for _, tc := range []struct {
		name  string
		sizes []int
		want  string
	}{
		{"cut in the only control", []int{15}, "- 5 more in the full report"},
		{"cut in the last control", []int{7, 7}, "- 4 more in the full report"},
		{"cut at a control", []int{10, 10}, "- 10 more in the full report"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rest []*finding.Finding
			for c, size := range tc.sizes {
				for i := range size {
					p := &model.Package{ID: model.MustPackageVersion(model.EcosystemNpm, fmt.Sprintf("p%d-%d", c, i), "1.0.0")}
					f := finding.ForPackage(finding.Meta{ControlID: fmt.Sprintf("control-%d", c), Family: finding.FamilyHygiene, Severity: finding.SeverityLow, Title: "Low"}, "package-lock.json", p, finding.Key{})
					rest = append(rest, &f)
				}
			}
			var b strings.Builder
			newInput(t, pkgReport()).details(&b, sections{rest: rest}, 10)
			assert.Contains(t, b.String(), tc.want)
		})
	}
}

// cryptoPullRequest is the crypto report in pull request mode: the change
// adds the MD5 call, and the policy fails on it. The RSA calls of the base
// are UNCHANGED and give no finding.
func cryptoPullRequest() *plugintest.MemState {
	s := plugintest.CryptoReport()
	h := *s.Header()
	h.Scan.Mode, h.Scan.BaseRef = report.ScanModeDelta, "origin/main"
	h.Tool.Version = "2.0.0-alpha.20261005063951"
	s.HeaderValue = &h
	var added []*finding.Finding
	for _, f := range s.FindingList {
		if f.Crypto.Algorithm == "MD5" {
			f.Change = model.ChangeAdded
			f.Gate = &finding.GateRecord{Action: finding.GateActionFail, Rules: []string{"no-new-weak-crypto"}}
			added = append(added, f)
		}
	}
	s.FindingList = added
	for _, c := range s.CapabilityList {
		for i := range c.CryptoAssets {
			for j := range c.CryptoAssets[i].Occurrences {
				c.CryptoAssets[i].Occurrences[j].Change = model.ChangeUnchanged
			}
		}
	}
	tr := *s.Trailer()
	tr.Gate = report.Gate{Outcome: report.GateFail, Rules: []string{"no-new-weak-crypto"}, FindingIDs: []string{added[0].ID}}
	s.TrailerValue = &tr
	return s
}

func TestCommentShowsAnAddedCryptoUseWithItsFix(t *testing.T) {
	c := newInput(t, cryptoPullRequest())
	c.dialect = dialect{}
	body := c.body()
	assert.Contains(t, body, "**MD5 (hash) is broken**")
	assert.Contains(t, body, "**Fix:** Use SHA-256 for integrity.")
	assert.Contains(t, body, "**Blocked by:** policy rule no-new-weak-crypto")
}

func TestCommentHasNoUnchangedCryptoUse(t *testing.T) {
	c := newInput(t, cryptoPullRequest())
	c.dialect = dialect{}
	body := c.body()
	for _, base := range []string{"is quantum-vulnerable", "src/keys.py", "src/sign.py", "src/digest.py"} {
		assert.NotContains(t, body, base, "the comment names no use of the base")
	}
}

func TestCommentSaysWhichChecksDidNotRun(t *testing.T) {
	tests := []struct {
		name    string
		gate    report.GateOutcome
		skipped []string
		status  string
		agent   string
	}{
		{"pass", report.GatePass, []string{"insights", "malysis"}, "The vulnerability, license and malware checks did not run.", "skipped: [insights, malysis]"},
		{"fail", report.GateFail, []string{"insights", "malysis", "actionrefs"}, "The vulnerability, license, malware and action commit checks did not run.", "skipped: [insights, malysis, actionrefs]"},
		{"one switch", report.GatePass, []string{"malysis"}, "The malware checks did not run.", "skipped: [malysis]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := pullRequest(tt.gate)
			h := *s.Header()
			h.Scan.Skipped = tt.skipped
			s.HeaderValue = &h
			c := newInput(t, s)
			c.dialect = dialect{}
			body := c.body()
			assert.Regexp(t, `\*\*Gate (passed|failed)\*\*[^\n]*\. `+regexp.QuoteMeta(tt.status)+"\n", body)
			assert.Contains(t, body, tt.agent)
		})
	}
}

func TestCommentWithAllChecksSaysNothingSkipped(t *testing.T) {
	c := newInput(t, pullRequest(report.GatePass))
	c.dialect = dialect{}
	body := c.body()
	assert.NotContains(t, body, "did not run")
	assert.NotContains(t, body, "skipped:")
}
