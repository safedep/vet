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
					Algorithm: a.Algorithm, Parameter: a.Parameter, Operation: a.Operation, Status: tc.status, Rule: a.Rule,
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
