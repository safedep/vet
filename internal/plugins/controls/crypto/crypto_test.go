package crypto

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/internal/crypto/rules"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/plugin/plugintest"
	"github.com/safedep/vet/v2/report"
)

// judged returns an asset with the verdict of a profile, with one
// occurrence for each line.
func judged(t *testing.T, profile string, u rules.Use, lines ...int) report.CryptoAsset {
	t.Helper()
	p, err := rules.ProfileNamed(profile)
	require.NoError(t, err)
	v := p.Judge(u)
	a := report.CryptoAsset{
		Algorithm: u.Algorithm, Parameter: u.Parameter, Hash: u.Hash, Mode: u.Mode, Padding: u.Padding, Operation: u.Operation, Root: u.Root,
		Status: finding.CryptoStatus(v.Status), Rule: v.Rule, Rules: v.Rules, Fix: v.Fix,
		DeprecatedAfter: v.DeprecatedAfter, DisallowedAfter: v.DisallowedAfter, Sources: v.Sources,
	}
	for _, l := range lines {
		a.Occurrences = append(a.Occurrences, report.CryptoOccurrence{
			Occurrence: report.Occurrence{File: "app/sign.py", Line: l, Language: "python", Callee: "hashlib.md5"},
			Function:   "Signer.sign",
		})
	}
	return a
}

func state(assets ...report.CryptoAsset) *plugintest.MemState {
	s := plugintest.NewMemState()
	s.CapabilityList = []*report.Capability{{ID: "crypto.test", Tags: []string{"cryptography"}, CryptoAssets: assets}}
	return s
}

func control(t *testing.T, profile string) *Control {
	t.Helper()
	c, err := New(plugin.MapConfig{"profile": profile})
	require.NoError(t, err)
	return c.(*Control)
}

func evaluate(t *testing.T, c *Control, s plugin.State) []finding.Finding {
	t.Helper()
	plugintest.TestControl(t, c, &model.Manifest{ID: "m1", Path: "requirements.txt", Ecosystem: model.EcosystemPyPI}, s)
	fs, err := c.EvaluateApplication(context.Background(), s)
	require.NoError(t, err)
	for _, f := range fs {
		require.NoError(t, f.Validate(), f.ID)
	}
	return fs
}

func TestFindingForEachOccurrence(t *testing.T) {
	cases := []struct {
		name    string
		profile string
		use     rules.Use
		control string
		title   string
		status  finding.CryptoStatus
	}{
		{"broken", "nist-ir-8547", rules.Use{Algorithm: "MD5", Operation: "hash"}, IDBroken, "MD5 (hash) is broken", finding.CryptoBroken},
		{"not approved", "nsa-2026-12", rules.Use{Algorithm: "ECDSA", Parameter: "P-256", Operation: "sign"}, IDBroken, "ECDSA P-256 (sign) is not approved under nsa-2026-12", finding.CryptoNotApproved},
		{"quantum-vulnerable", "nist-ir-8547", rules.Use{Algorithm: "RSA", Parameter: "2048", Operation: "keygen"}, IDQuantumVulnerable, "RSA-2048 (keygen) is quantum-vulnerable", finding.CryptoQuantumVulnerable},
		{"unknown size", "nist-ir-8547", rules.Use{Algorithm: "RSA", Operation: "sign"}, IDQuantumVulnerable, "RSA (size ?) (sign) is quantum-vulnerable", finding.CryptoQuantumVulnerable},
		{"no operation", "nist-ir-8547", rules.Use{Algorithm: "MD5"}, IDBroken, "MD5 is broken", finding.CryptoBroken},
		{"HMAC with MD5", "nist-ir-8547", rules.Use{Algorithm: "HMAC", Hash: "MD5", Operation: "mac"}, IDBroken, "HMAC-MD5 (mac) is not approved under nist-ir-8547", finding.CryptoNotApproved},
		{"a signature with SHA-1", "nist-ir-8547", rules.Use{Algorithm: "RSA", Hash: "SHA-1", Operation: "sign"}, IDBroken, "RSA (size ?) with SHA-1 (sign) is broken", finding.CryptoBroken},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := judged(t, tc.profile, tc.use, 12, 30)
			fs := evaluate(t, control(t, tc.profile), state(a))
			require.Len(t, fs, 2)
			p, err := rules.ProfileNamed(tc.profile)
			require.NoError(t, err)
			for i, f := range fs {
				assert.Equal(t, tc.control, f.ControlID)
				assert.Equal(t, finding.FamilyCrypto, f.Family)
				assert.Equal(t, finding.SeverityLow, f.Severity)
				assert.Equal(t, finding.ConfidenceMedium, f.Confidence)
				assert.Equal(t, tc.title, f.Title)
				assert.Equal(t, p.Why(a.Rule), f.Description)
				assert.Equal(t, finding.SubjectFile, f.Subject.Kind)
				assert.Equal(t, &finding.Locus{Path: "app/sign.py", StartLine: a.Occurrences[i].Line, EndLine: a.Occurrences[i].Line}, f.Locus)
				assert.Equal(t, a.Sources, f.References)
				require.NotNil(t, f.Remediation)
				assert.Equal(t, a.Fix, f.Remediation.Summary)
				assert.Equal(t, []finding.Evidence{{
					Source:  "crypto-rules",
					Summary: "Rule " + a.Rule + " of profile " + tc.profile + ", rules version " + rulesVersion() + ". Use: security.",
				}}, f.Evidence)
				assert.Equal(t, &finding.Crypto{
					Algorithm: a.Algorithm, Parameter: a.Parameter, Hash: a.Hash, Operation: a.Operation, Status: tc.status, Rule: a.Rule,
					Profile: tc.profile, DeprecatedAfter: a.DeprecatedAfter, DisallowedAfter: a.DisallowedAfter, Use: "security",
				}, f.Crypto)
			}
			assert.NotEqual(t, fs[0].ID, fs[1].ID)
		})
	}
}

func TestAcceptableAndUnknownGiveNoFinding(t *testing.T) {
	s := state(
		judged(t, "nist-ir-8547", rules.Use{Algorithm: "SHA-256", Operation: "hash"}, 1),
		judged(t, "nist-ir-8547", rules.Use{Algorithm: "ChaCha20-Poly1305"}, 2),
		judged(t, "nist-ir-8547", rules.Use{Operation: "hash"}, 3),
	)
	assert.Empty(t, evaluate(t, control(t, "nist-ir-8547"), s))
}

func TestPullRequestModeReportsOnlyAddedUses(t *testing.T) {
	a := judged(t, "nist-ir-8547", rules.Use{Algorithm: "MD5", Operation: "hash"}, 4, 9)
	a.Occurrences[0].Change = model.ChangeUnchanged
	a.Occurrences[1].Change = model.ChangeAdded
	removed := judged(t, "nist-ir-8547", rules.Use{Algorithm: "SHA-1", Operation: "hash"}, 20)
	s := state(a)
	s.CapabilityList = append(s.CapabilityList, &report.Capability{ID: "crypto.sha1", Change: model.ChangeRemoved, CryptoAssets: []report.CryptoAsset{removed}})

	fs := evaluate(t, control(t, "nist-ir-8547"), s)
	require.Len(t, fs, 1)
	assert.Equal(t, 9, fs[0].Locus.StartLine)
	assert.Equal(t, model.ChangeAdded, fs[0].Change)
}

func TestFindingIDIsStableWhenTheCallMoves(t *testing.T) {
	c := control(t, "nist-ir-8547")
	before := evaluate(t, c, state(judged(t, "nist-ir-8547", rules.Use{Algorithm: "MD5", Operation: "hash"}, 4, 9)))
	after := evaluate(t, c, state(judged(t, "nist-ir-8547", rules.Use{Algorithm: "MD5", Operation: "hash"}, 14, 19)))
	require.Len(t, before, 2)
	require.Len(t, after, 2)
	assert.Equal(t, before[0].ID, after[0].ID)
	assert.Equal(t, before[1].ID, after[1].ID)
}

func TestIdleWithNoProfile(t *testing.T) {
	c, err := New(plugin.MapConfig(nil))
	require.NoError(t, err)
	assert.True(t, c.(*Control).Idle())
	assert.False(t, control(t, "nist-ir-8547").Idle())

	p, err := ProfileOf(plugin.MapConfig(nil))
	require.NoError(t, err)
	assert.Nil(t, p)
	assert.Nil(t, Info(p))
	p, err = ProfileOf(plugin.MapConfig{"profile": "nsa-2026-12"})
	require.NoError(t, err)
	assert.Equal(t, &report.CryptoInfo{Profile: "nsa-2026-12", RulesVersion: rules.Version}, Info(p))
}

func TestReservedProfileIsAConfigError(t *testing.T) {
	_, err := New(plugin.MapConfig{"profile": "cnsa-2.0"})
	require.Error(t, err)
	assert.True(t, errors.Is(err, rules.ErrReservedProfile))
	assert.Contains(t, err.Error(), "nist-ir-8547 or nsa-2026-12")

	_, err = New(plugin.MapConfig{"profile": "fips"})
	require.Error(t, err)
	assert.True(t, errors.Is(err, rules.ErrUnknownProfile))
	assert.Equal(t, `unknown crypto profile "fips": use nist-ir-8547 or nsa-2026-12`, err.Error())
}

func TestSchemaListsEachProfile(t *testing.T) {
	c := control(t, "nist-ir-8547")
	want := append(rules.Profiles(), rules.Reserved()...)
	assert.ElementsMatch(t, want, profileNames(t, c.OptionsSchema()))
}

func rulesVersion() string { return strconv.Itoa(rules.Version) }

// profileNames returns the enum of the profile option in a schema.
func profileNames(t *testing.T, schema []byte) []string {
	t.Helper()
	var s struct {
		Properties struct {
			Profile struct {
				Enum []string `json:"enum"`
			} `json:"profile"`
		} `json:"properties"`
	}
	require.NoError(t, json.Unmarshal(schema, &s))
	return s.Properties.Profile.Enum
}

func TestNotSecurityUseIsInfo(t *testing.T) {
	cases := []struct {
		name       string
		edit       func(*report.CryptoOccurrence)
		confidence finding.Confidence
		evidence   string
	}{
		{"declared", func(o *report.CryptoOccurrence) { o.NotSecurity = true }, finding.ConfidenceHigh, "Use: not-security (the call says usedforsecurity=False)."},
		{"test file", func(o *report.CryptoOccurrence) { o.File, o.Test = "tests/test_sign.py", true }, finding.ConfidenceMedium, "Use: not-security (test file)."},
		{"example path", func(o *report.CryptoOccurrence) { o.File = "examples/sign.py" }, finding.ConfidenceMedium, "Use: not-security (third-party or example path)."},
		{"checksum", func(o *report.CryptoOccurrence) { o.Function = "Store.etag" }, finding.ConfidenceMedium, "Use: not-security (the function builds a checksum or a cache key)."},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := judged(t, "nist-ir-8547", rules.Use{Algorithm: "MD5", Operation: "hash"}, 3)
			tc.edit(&a.Occurrences[0])
			fs := evaluate(t, control(t, "nist-ir-8547"), state(a))
			require.Len(t, fs, 1)
			assert.Equal(t, finding.SeverityInfo, fs[0].Severity)
			assert.Equal(t, tc.confidence, fs[0].Confidence)
			assert.Equal(t, "not-security", fs[0].Crypto.Use)
			assert.Equal(t, "Rule classical/md5 of profile nist-ir-8547, rules version "+rulesVersion()+". "+tc.evidence, fs[0].Evidence[0].Summary)
		})
	}
}

func TestCryptoFindingsShipLow(t *testing.T) {
	for _, info := range control(t, "nist-ir-8547").Controls() {
		assert.False(t, info.Attack, info.ID)
		assert.Equal(t, finding.SeverityLow, info.Severity, info.ID)
	}
	uses := []rules.Use{
		{Algorithm: "MD5", Operation: "hash"},
		{Algorithm: "SHA-1", Operation: "hash"},
		{Algorithm: "DES", Operation: "encrypt"},
		{Algorithm: "RSA", Parameter: "1024", Operation: "keygen"},
		{Algorithm: "RSA", Parameter: "2048", Operation: "sign"},
		{Algorithm: "ECDSA", Parameter: "P-256", Operation: "verify"},
		{Algorithm: "DSA", Operation: "sign"},
		{Algorithm: "AES", Mode: "ECB", Operation: "encrypt"},
	}
	for _, profile := range rules.Profiles() {
		c := control(t, profile)
		for _, u := range uses {
			for _, test := range []bool{false, true} {
				a := judged(t, profile, u, 1)
				a.Occurrences[0].Test = test
				for _, f := range evaluate(t, c, state(a)) {
					assert.Contains(t, []finding.Severity{finding.SeverityLow, finding.SeverityInfo}, f.Severity, f.Title)
					assert.Nil(t, f.Attack, f.Title)
				}
			}
		}
	}
}

func TestOneAssetOfTwoCapabilitiesGivesTwoFindings(t *testing.T) {
	a := judged(t, "nist-ir-8547", rules.Use{Algorithm: "MD5", Operation: "hash"}, 5)
	b := judged(t, "nist-ir-8547", rules.Use{Algorithm: "MD5", Operation: "hash"}, 7)
	s := plugintest.NewMemState()
	s.CapabilityList = []*report.Capability{
		{ID: "crypto.by-name.hash", CryptoAssets: []report.CryptoAsset{a}},
		{ID: "crypto.md5", CryptoAssets: []report.CryptoAsset{b}},
	}
	fs := evaluate(t, control(t, "nist-ir-8547"), s)
	require.Len(t, fs, 2)
	assert.NotEqual(t, fs[0].ID, fs[1].ID)
}

func TestAddedUseHasTheIDOfAFullScan(t *testing.T) {
	c := control(t, "nist-ir-8547")
	full := evaluate(t, c, state(judged(t, "nist-ir-8547", rules.Use{Algorithm: "MD5", Operation: "hash"}, 4, 9)))
	require.Len(t, full, 2)
	pr := judged(t, "nist-ir-8547", rules.Use{Algorithm: "MD5", Operation: "hash"}, 4, 9)
	pr.Occurrences[0].Change = model.ChangeUnchanged
	pr.Occurrences[1].Change = model.ChangeAdded
	added := evaluate(t, c, state(pr))
	require.Len(t, added, 1)
	assert.Equal(t, full[1].ID, added[0].ID)
}
