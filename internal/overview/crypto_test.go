package overview

import (
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/report"
)

func cryptoFinding(status finding.CryptoStatus, algorithm, parameter string, change model.Change, line int) *finding.Finding {
	f := finding.ForFile(finding.Meta{ControlID: "crypto-quantum-vulnerable", Family: finding.FamilyCrypto, Severity: finding.SeverityLow, Title: algorithm},
		finding.Locus{Path: "a.py", StartLine: line, EndLine: line}, finding.Key{Discriminator: algorithm + parameter + strconv.Itoa(line)})
	f.Change = change
	f.Crypto = &finding.Crypto{Algorithm: algorithm, Parameter: parameter, Status: status}
	return &f
}

func vulnerable(n int, algorithm, parameter string) []*finding.Finding {
	var out []*finding.Finding
	for i := range n {
		out = append(out, cryptoFinding(finding.CryptoQuantumVulnerable, algorithm, parameter, "", i+1))
	}
	return out
}

func TestCollapsed(t *testing.T) {
	failing := cryptoFinding(finding.CryptoQuantumVulnerable, "RSA", "2048", "", 1)
	failing.Gate = &finding.GateRecord{Action: finding.GateActionFail}
	cases := []struct {
		name string
		f    *finding.Finding
		want bool
	}{
		{"a quantum-vulnerable use of a full scan", cryptoFinding(finding.CryptoQuantumVulnerable, "RSA", "2048", "", 1), true},
		{"an unchanged quantum-vulnerable use", cryptoFinding(finding.CryptoQuantumVulnerable, "RSA", "2048", model.ChangeUnchanged, 1), true},
		{"an added quantum-vulnerable use", cryptoFinding(finding.CryptoQuantumVulnerable, "RSA", "2048", model.ChangeAdded, 1), false},
		{"a use that fails the gate", failing, false},
		{"a finding of another family", &finding.Finding{Family: finding.FamilyVulnerability}, false},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, Collapsed(tc.f), tc.name)
	}
}

func TestBrokenFindingIsNeverCollapsed(t *testing.T) {
	for _, s := range []finding.CryptoStatus{finding.CryptoBroken, finding.CryptoNotApproved} {
		for _, c := range []model.Change{"", model.ChangeUnchanged, model.ChangeAdded} {
			assert.False(t, Collapsed(cryptoFinding(s, "MD5", "", c, 1)), "%s %s", s, c)
		}
	}
}

func TestCryptoSummaryLine(t *testing.T) {
	concat := func(groups ...[]*finding.Finding) []*finding.Finding {
		var out []*finding.Finding
		for _, g := range groups {
			out = append(out, g...)
		}
		return out
	}
	unknownAlgorithm := &report.Capability{ID: "crypto.by-name.hash", CryptoAssets: []report.CryptoAsset{{
		Operation: "hash", Status: finding.CryptoUnknown, Occurrences: []report.CryptoOccurrence{{}, {}},
	}}}
	cases := []struct {
		name     string
		findings []*finding.Finding
		caps     []*report.Capability
		want     []string
	}{
		{name: "no use", want: nil},
		{name: "a broken use only", findings: []*finding.Finding{cryptoFinding(finding.CryptoBroken, "MD5", "", "", 1)}, want: []string{
			"Crypto  broken or not approved: 1 use",
		}},
		{
			name:     "three labels",
			findings: concat(vulnerable(12, "RSA", "2048"), vulnerable(3, "X25519", ""), vulnerable(8, "ECDSA", "P-256"), vulnerable(5, "RSA", "")),
			want: []string{
				"Crypto  quantum-vulnerable: 28 uses (RSA 17, ECDSA P-256 8, X25519 3), 5 with unknown key size or curve",
				"        vet report capability list --tag quantum-vulnerable",
			},
		},
		{
			name:     "five labels",
			findings: concat(vulnerable(5, "RSA", "2048"), vulnerable(4, "ECDSA", "P-256"), vulnerable(3, "ECDH", "P-384"), vulnerable(2, "Ed25519", ""), vulnerable(2, "DH", "2048")),
			want: []string{
				"Crypto  quantum-vulnerable: 16 uses (RSA 5, ECDSA P-256 4, ECDH P-384 3, and 2 more)",
				"        vet report capability list --tag quantum-vulnerable",
			},
		},
		{
			name: "an added use is not counted",
			findings: []*finding.Finding{
				cryptoFinding(finding.CryptoQuantumVulnerable, "RSA", "2048", model.ChangeAdded, 1),
				cryptoFinding(finding.CryptoQuantumVulnerable, "RSA", "2048", model.ChangeUnchanged, 2),
			},
			want: []string{
				"Crypto  quantum-vulnerable: 1 use (RSA 1)",
				"        vet report capability list --tag quantum-vulnerable",
			},
		},
		{
			name:     "uses with an unknown algorithm",
			findings: vulnerable(1, "ECDSA", "P-256"),
			caps:     []*report.Capability{unknownAlgorithm},
			want: []string{
				"Crypto  quantum-vulnerable: 1 use (ECDSA P-256 1)",
				"        unknown algorithm: 2 uses",
				"        vet report capability list --tag quantum-vulnerable",
				"        vet report capability list --tag unknown",
			},
		},
		{
			name: "only uses with an unknown algorithm",
			caps: []*report.Capability{unknownAlgorithm},
			want: []string{
				"Crypto  unknown algorithm: 2 uses",
				"        vet report capability list --tag unknown",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, SummarizeCrypto(tc.findings, tc.caps).Lines())
		})
	}
}

func TestBrokenUsesThatTheTableCutsAreCounted(t *testing.T) {
	fs := append(vulnerable(2, "RSA", "2048"), cryptoFinding(finding.CryptoBroken, "MD5", "", "", 9), cryptoFinding(finding.CryptoNotApproved, "DSA", "", "", 10))
	s := SummarizeCrypto(fs, nil)
	assert.Equal(t, 2, s.Broken)
	s.BrokenHidden = 2
	assert.Equal(t, []string{
		"Crypto  broken or not approved: 2 uses, 2 not in the table",
		"        quantum-vulnerable: 2 uses (RSA 2)",
		"        vet report capability list --tag broken --tag not-approved",
		"        vet report capability list --tag quantum-vulnerable",
	}, s.Lines())
}

func TestRemovedCapabilityIsNotCounted(t *testing.T) {
	gone := &report.Capability{ID: "crypto.by-name.hash", Change: model.ChangeRemoved, CryptoAssets: []report.CryptoAsset{{
		Operation: "hash", Occurrences: []report.CryptoOccurrence{{}},
	}}}
	assert.Zero(t, SummarizeCrypto(nil, []*report.Capability{gone}).UnknownAlgorithm)
}

func asset(alg, param, op string, status finding.CryptoStatus, files ...string) report.CryptoAsset {
	a := report.CryptoAsset{Algorithm: alg, Parameter: param, Operation: op, Status: status, Library: "stdlib"}
	for i, f := range files {
		a.Occurrences = append(a.Occurrences, report.CryptoOccurrence{Occurrence: report.Occurrence{File: f, Line: i + 1}})
	}
	return a
}

func TestCryptoTableOrder(t *testing.T) {
	caps := []*report.Capability{
		{ID: "crypto.rsa", CryptoAssets: []report.CryptoAsset{
			asset("RSA", "2048", "keygen", finding.CryptoQuantumVulnerable, "k.py", "k.py", "j.py"),
			asset("RSA", "1024", "keygen", finding.CryptoBroken, "old.py"),
		}},
		{ID: "crypto.sha256", CryptoAssets: []report.CryptoAsset{asset("SHA-256", "", "hash", finding.CryptoAcceptable, "a.py", "b.py")}},
		{ID: "crypto.dsa", CryptoAssets: []report.CryptoAsset{asset("DSA", "2048", "sign", finding.CryptoNotApproved, "d.py")}},
		{ID: "crypto.by-name.hash", CryptoAssets: []report.CryptoAsset{asset("", "", "hash", finding.CryptoUnknown, "n.py")}},
		{ID: "crypto.md5", CryptoAssets: []report.CryptoAsset{asset("MD5", "", "hash", finding.CryptoBroken, "m.py")}},
		{ID: "crypto.gone", Change: model.ChangeRemoved, CryptoAssets: []report.CryptoAsset{asset("DES", "", "encrypt", finding.CryptoBroken, "x.py")}},
	}
	got := CryptoInventory(caps, "nist-ir-8547")
	assert.Equal(t, "Crypto: 9 uses in 8 files, 6 need action (profile nist-ir-8547)", got.Heading())
	assert.Equal(t, 2, got.Acceptable)
	assert.Equal(t, []CryptoRow{
		{Status: finding.CryptoBroken, Label: "MD5", Operation: "hash", Where: "m.py:1", Library: "stdlib"},
		{Status: finding.CryptoBroken, Label: "RSA-1024", Operation: "keygen", Where: "old.py:1", Library: "stdlib"},
		{Status: finding.CryptoNotApproved, Label: "DSA-2048", Operation: "sign", Where: "d.py:1", Library: "stdlib"},
		{Status: finding.CryptoQuantumVulnerable, Label: "RSA-2048", Operation: "keygen", Where: "k.py:1 (+2)", Library: "stdlib"},
		{Status: finding.CryptoUnknown, Label: "unknown algorithm (hash)", Operation: "hash", Where: "n.py:1", Library: "stdlib"},
	}, got.Rows)
}

// TestCutAssetCountsEachCall holds the counts of a report file whose
// assets keep the first calls and occurrence_count.
func TestCutAssetCountsEachCall(t *testing.T) {
	md5 := asset("MD5", "", "hash", finding.CryptoBroken, "a.py", "a.py")
	md5.OccurrenceCount = 1209
	byName := asset("", "", "hash", finding.CryptoUnknown, "n.py")
	byName.OccurrenceCount = 1100
	caps := []*report.Capability{
		{ID: "crypto.md5", CryptoAssets: []report.CryptoAsset{md5}},
		{ID: "crypto.by-name.hash", CryptoAssets: []report.CryptoAsset{byName}},
	}
	got := CryptoInventory(caps, "nist-ir-8547")
	assert.Equal(t, 2309, got.Uses)
	assert.Equal(t, 1209, got.Action)
	assert.Equal(t, "a.py:1 (+1208)", got.Rows[0].Where)
	assert.Equal(t, 1100, SummarizeCrypto(nil, caps).UnknownAlgorithm)
}
