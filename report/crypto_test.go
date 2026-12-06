package report

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCryptoAssetKey(t *testing.T) {
	a := CryptoAsset{Algorithm: "RSA", Parameter: "2048", KeyBits: 2048, Operation: "keygen"}
	same := a
	same.Library = "stdlib"
	same.Occurrences = []CryptoOccurrence{{Occurrence: Occurrence{File: "a.go", Line: 1}}}
	same.Status = "broken"
	assert.Equal(t, a.Key(), same.Key(), "the library, the occurrences and the verdict are not in the key")

	parts := []func(c *CryptoAsset){
		func(c *CryptoAsset) { c.Algorithm = "DSA" },
		func(c *CryptoAsset) { c.Parameter = "4096" },
		func(c *CryptoAsset) { c.Hash = "SHA-256" },
		func(c *CryptoAsset) { c.Mode = "GCM" },
		func(c *CryptoAsset) { c.Padding = "OAEP" },
		func(c *CryptoAsset) { c.Operation = "sign" },
		func(c *CryptoAsset) { c.Root = true },
	}
	seen := map[string]bool{a.Key(): true}
	for i, f := range parts {
		c := a
		f(&c)
		assert.False(t, seen[c.Key()], "part %d is not in the key", i)
		seen[c.Key()] = true
	}
	x := CryptoAsset{Algorithm: "HMAC", Hash: "SHA-512/256", Operation: "mac"}
	y := CryptoAsset{Algorithm: "HMAC", Hash: "SHA-512", Mode: "256", Operation: "mac"}
	assert.NotEqual(t, x.Key(), y.Key(), "a slash in a name does not join two parts")
	assert.Equal(t, "HMAC||SHA-512/256|||mac|", x.Key())
}

func TestCryptoAssetLabel(t *testing.T) {
	cases := []struct {
		asset CryptoAsset
		want  string
	}{
		{CryptoAsset{Algorithm: "RSA", Parameter: "2048", KeyBits: 2048}, "RSA-2048"},
		{CryptoAsset{Algorithm: "RSA"}, "RSA (size ?)"},
		{CryptoAsset{Algorithm: "DH"}, "DH (size ?)"},
		{CryptoAsset{Algorithm: "ECDSA", Parameter: "P-256"}, "ECDSA P-256"},
		{CryptoAsset{Algorithm: "ECDSA"}, "ECDSA (curve ?)"},
		{CryptoAsset{Algorithm: "AES", Parameter: "256", KeyBits: 256, Mode: "GCM"}, "AES-256-GCM"},
		{CryptoAsset{Algorithm: "AES", Mode: "ECB"}, "AES-ECB"},
		{CryptoAsset{Algorithm: "AES"}, "AES"},
		{CryptoAsset{Algorithm: "MD5"}, "MD5"},
		{CryptoAsset{Algorithm: "X25519"}, "X25519"},
		{CryptoAsset{Algorithm: "ML-KEM", Parameter: "ML-KEM-768"}, "ML-KEM-768"},
		{CryptoAsset{Algorithm: "HMAC", Hash: "MD5"}, "HMAC-MD5"},
		{CryptoAsset{Algorithm: "PBKDF2", Hash: "SHA-256"}, "PBKDF2-SHA-256"},
		{CryptoAsset{Algorithm: "RSA", Hash: "SHA-1"}, "RSA (size ?) with SHA-1"},
		{CryptoAsset{Algorithm: "RSA", Parameter: "2048", Hash: "SHA-256"}, "RSA-2048 with SHA-256"},
		{CryptoAsset{Algorithm: "ECDSA", Parameter: "P-256", Hash: "SHA-1"}, "ECDSA P-256 with SHA-1"},
		{CryptoAsset{}, "unknown algorithm"},
		{CryptoAsset{Mode: "GCM"}, "unknown algorithm"},
		{CryptoAsset{Operation: "keygen"}, "unknown algorithm (keygen)"},
		{CryptoAsset{Algorithm: "EC", Parameter: "P-256"}, "EC P-256"},
		{CryptoAsset{Algorithm: "EC"}, "EC (curve ?)"},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, c.asset.Label(), "%+v", c.asset)
	}
}

func TestUnknownAlgorithmIsAbsentInJSON(t *testing.T) {
	b, err := json.Marshal(CryptoAsset{Operation: "hash", Occurrences: []CryptoOccurrence{}})
	require.NoError(t, err)
	assert.NotContains(t, string(b), "algorithm")
}

func TestSchemaListsTheCryptoStatus(t *testing.T) {
	b, err := Schema()
	assert.NoError(t, err)
	assert.Contains(t, string(b), `"quantum-vulnerable"`)
	assert.Contains(t, string(b), `"crypto_assets"`)
}

func TestNeedsParameter(t *testing.T) {
	for alg, want := range map[string]bool{"RSA": true, "DSA": true, "DH": true, "ECDSA": true, "ECDH": true, "EC": true, "Ed25519": false, "X25519": false, "MD5": false} {
		assert.Equal(t, want, NeedsParameter(alg), alg)
	}
}

func TestForReportCapsTheOccurrencesOfAnAsset(t *testing.T) {
	many := make([]CryptoOccurrence, MaxReportOccurrences+500)
	for i := range many {
		many[i].Line = i + 1
	}
	c := &Capability{ID: "crypto.md5", CryptoAssets: []CryptoAsset{{Algorithm: "MD5", Occurrences: many}, {Algorithm: "SHA-1", Occurrences: many[:3]}}}
	rec := &Record{Kind: KindCapability, Capability: c}

	got := rec.ForReport()
	require.Len(t, got.Capability.CryptoAssets, 2)
	assert.Len(t, got.Capability.CryptoAssets[0].Occurrences, MaxReportOccurrences)
	assert.Equal(t, MaxReportOccurrences+500, got.Capability.CryptoAssets[0].OccurrenceCount)
	assert.Equal(t, 1, got.Capability.CryptoAssets[0].Occurrences[0].Line, "the report keeps the first calls")
	assert.Len(t, got.Capability.CryptoAssets[1].Occurrences, 3)
	assert.Equal(t, 3, got.Capability.CryptoAssets[1].OccurrenceCount)
	assert.Len(t, c.CryptoAssets[0].Occurrences, MaxReportOccurrences+500, "the record of the scan keeps every call")

	cut := &Record{Kind: KindCapability, Capability: &Capability{CryptoAssets: []CryptoAsset{{Algorithm: "MD5", Occurrences: many[:MaxReportOccurrences], OccurrenceCount: 1209}}}}
	assert.Equal(t, 1209, cut.ForReport().Capability.CryptoAssets[0].OccurrenceCount, "a cut scan keeps the number of all its calls")
	assert.Equal(t, 1209, cut.ForReport().Capability.CryptoAssets[0].Calls())

	f := &Record{Kind: KindFinding}
	assert.Same(t, f, f.ForReport(), "another record is the same")
}
