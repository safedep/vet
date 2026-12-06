//go:build cgo

package codeusage

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/internal/crypto/rules"
	"github.com/safedep/vet/v2/internal/gitbase/gitbasetest"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/report"
)

const md5AndRSA = "import hashlib\nfrom cryptography.hazmat.primitives.asymmetric import rsa\n\nhashlib.md5(b'x')\nrsa.generate_private_key(65537, 2048)\n"

// judgedAssets scans the code under a profile and returns its assets by
// label.
func judgedAssets(t *testing.T, profile *rules.Profile) map[string]report.CryptoAsset {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, "a.py", md5AndRSA)
	o := Options{Crypto: profile}
	caps, err := NewWith(dir, o, newAnalyzer(o)).Capabilities(context.Background(), nil)
	require.NoError(t, err)
	out := map[string]report.CryptoAsset{}
	for _, c := range caps {
		for _, a := range c.CryptoAssets {
			out[a.Label()] = a
		}
	}
	return out
}

func TestJudgedAssetsCarryTheVerdict(t *testing.T) {
	p, err := rules.ProfileNamed("nist-ir-8547")
	require.NoError(t, err)
	got := judgedAssets(t, p)
	require.Contains(t, got, "MD5")
	require.Contains(t, got, "RSA-2048")

	md5 := got["MD5"]
	assert.Equal(t, finding.CryptoBroken, md5.Status)
	assert.Equal(t, "classical/md5", md5.Rule)
	assert.NotEmpty(t, md5.Fix)
	assert.NotEmpty(t, md5.Sources)

	key := got["RSA-2048"]
	v := p.Judge(rules.Use{Algorithm: "RSA", Parameter: "2048", Operation: "keygen"})
	assert.Equal(t, finding.CryptoStatus(v.Status), key.Status)
	assert.Equal(t, finding.CryptoQuantumVulnerable, key.Status)
	assert.Equal(t, v.Rule, key.Rule)
	assert.Equal(t, v.Rules, key.Rules)
	assert.Equal(t, v.Fix, key.Fix)
	assert.Equal(t, v.DeprecatedAfter, key.DeprecatedAfter)
	assert.Equal(t, v.DisallowedAfter, key.DisallowedAfter)
	assert.Equal(t, v.Sources, key.Sources)
}

func TestNoProfileGivesNoStatus(t *testing.T) {
	for label, a := range judgedAssets(t, nil) {
		assert.Empty(t, a.Status, label)
		assert.Empty(t, a.Rule, label)
		assert.Empty(t, a.Rules, label)
		assert.Empty(t, a.Fix, label)
		assert.Empty(t, a.Sources, label)
		assert.Zero(t, a.DisallowedAfter, label)
	}
}

func TestRemovedCapabilityKeepsItsVerdict(t *testing.T) {
	p, err := rules.ProfileNamed("nist-ir-8547")
	require.NoError(t, err)
	dir := gitbasetest.Repo(t, map[string]string{"a.py": "import hashlib\n\nhashlib.md5(b'x')\n", "b.py": "x = 1\n"})
	require.NoError(t, os.Remove(filepath.Join(dir, "a.py")))
	o := Options{Crypto: p, BaseRef: "HEAD"}
	caps, err := NewWith(dir, o, newAnalyzer(o)).Capabilities(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, caps, 1)
	assert.Equal(t, model.ChangeRemoved, caps[0].Change)
	require.Len(t, caps[0].CryptoAssets, 1)
	assert.Equal(t, finding.CryptoBroken, caps[0].CryptoAssets[0].Status, "a removed use keeps its status, so a report can say what the change removes")
}

// TestJCASignatureWithAWeakHashIsNotOnlyQuantumVulnerable holds the
// status of Signature.getInstance with MD5 or SHA-1. The call cannot tell
// sign from verify, so the less severe status of the two holds.
func TestJCASignatureWithAWeakHashIsNotOnlyQuantumVulnerable(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "S.java", "import java.security.Signature;\nclass S {\n  void f() throws Exception {\n    Signature.getInstance(\"MD5withRSA\");\n    Signature.getInstance(\"SHA1withRSA\");\n    Signature.getInstance(\"SHA1withECDSA\");\n  }\n}\n")
	p, err := rules.ProfileNamed("nist-ir-8547")
	require.NoError(t, err)
	o := Options{Crypto: p}
	caps, err := NewWith(dir, o, newAnalyzer(o)).Capabilities(context.Background(), nil)
	require.NoError(t, err)
	got := map[int]string{}
	for _, c := range caps {
		for _, a := range c.CryptoAssets {
			for _, oc := range a.Occurrences {
				got[oc.Line] = string(a.Status) + " " + a.Rule
			}
		}
	}
	assert.Equal(t, map[int]string{
		4: "broken classical/md5-signature",
		5: "not-approved classical/sha1-verify",
		6: "not-approved classical/sha1-verify",
	}, got)
}

// TestScanWithNoProfileKeepsAtMostTheReportCallsOfAnAsset holds the size
// of a default scan with many calls of one algorithm. No finding needs the
// calls, so the scan keeps the calls of the report and their number.
func TestScanWithNoProfileKeepsAtMostTheReportCallsOfAnAsset(t *testing.T) {
	dir := t.TempDir()
	var b strings.Builder
	b.WriteString("import hashlib\n\n\ndef f(x):\n")
	n := report.MaxReportOccurrences + 5
	for range n {
		b.WriteString("    hashlib.md5(x)\n")
	}
	write(t, dir, "a.py", b.String())
	count := func(o Options) (int, int) {
		caps, err := NewWith(dir, o, newAnalyzer(o)).Capabilities(context.Background(), nil)
		require.NoError(t, err)
		for _, c := range caps {
			for _, a := range c.CryptoAssets {
				return len(a.Occurrences), a.OccurrenceCount
			}
		}
		return 0, 0
	}
	got, total := count(Options{})
	assert.Equal(t, report.MaxReportOccurrences, got)
	assert.Equal(t, n, total)

	p, err := rules.ProfileNamed("nist-ir-8547")
	require.NoError(t, err)
	got, _ = count(Options{Crypto: p})
	assert.Equal(t, n, got, "with a profile each call gives a finding, so the scan keeps each one")
}
