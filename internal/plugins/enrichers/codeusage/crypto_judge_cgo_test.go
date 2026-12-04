//go:build cgo

package codeusage

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/internal/crypto/rules"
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
	caps, err := NewWith(dir, o, newAnalyzer(o)).Capabilities(context.Background())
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
