package cyclonedx

import (
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/report"
)

func intp(n int) *int { return &n }

func TestAssetComponent(t *testing.T) {
	occ := []report.CryptoOccurrence{{Occurrence: report.Occurrence{File: "k.py", Line: 4, Column: 5, Callee: "rsa//generate_private_key"}}, {Occurrence: report.Occurrence{File: "k.py", Line: 9, Callee: "rsa//generate_private_key"}}}
	cases := []struct {
		name  string
		asset report.CryptoAsset
		ref   string
		want  cdx.CryptoAlgorithmProperties
	}{
		{
			"an RSA key",
			report.CryptoAsset{Algorithm: "RSA", Parameter: "2048", Operation: "keygen"},
			"xbom:crypto.test/RSA/2048////keygen/",
			cdx.CryptoAlgorithmProperties{
				Primitive: cdx.CryptoPrimitivePKE, ParameterSetIdentifier: "2048", CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionKeygen},
				ClassicalSecurityLevel: intp(112), NistQuantumSecurityLevel: intp(0),
			},
		},
		{
			"an RSA signature with PSS",
			report.CryptoAsset{Algorithm: "RSA", Hash: "SHA-256", Padding: "PSS", Operation: "sign"},
			"xbom:crypto.test/RSA//SHA-256//PSS/sign/",
			cdx.CryptoAlgorithmProperties{
				Primitive: cdx.CryptoPrimitiveSignature, AlgorithmFamily: "RSASSA-PSS", Padding: cdx.CryptoPaddingOther,
				CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionSign}, NistQuantumSecurityLevel: intp(0),
			},
		},
		{
			"an ECDSA key on a NIST curve",
			report.CryptoAsset{Algorithm: "ECDSA", Parameter: "P-256", Operation: "keygen"},
			"xbom:crypto.test/ECDSA/P-256////keygen/",
			cdx.CryptoAlgorithmProperties{
				Primitive: cdx.CryptoPrimitiveSignature, AlgorithmFamily: "ECDSA", EllipticCurve: "nist/P-256",
				CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionKeygen}, ClassicalSecurityLevel: intp(128), NistQuantumSecurityLevel: intp(0),
			},
		},
		{
			"AES-256-GCM",
			report.CryptoAsset{Algorithm: "AES", Parameter: "256", Mode: "GCM", Operation: "encrypt"},
			"xbom:crypto.test/AES/256//GCM//encrypt/",
			cdx.CryptoAlgorithmProperties{
				Primitive: cdx.CryptoPrimitiveBlockCipher, AlgorithmFamily: "AES", ParameterSetIdentifier: "256", Mode: cdx.CryptoAlgorithmModeGCM,
				CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionEncrypt}, ClassicalSecurityLevel: intp(256), NistQuantumSecurityLevel: intp(5),
			},
		},
		{
			"SHA-256",
			report.CryptoAsset{Algorithm: "SHA-256", Operation: "hash"},
			"xbom:crypto.test/SHA-256/////hash/",
			cdx.CryptoAlgorithmProperties{Primitive: cdx.CryptoPrimitiveHash, AlgorithmFamily: "SHA-2", CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionDigest}},
		},
		{
			"HMAC",
			report.CryptoAsset{Algorithm: "HMAC", Hash: "SHA-1", Operation: "mac"},
			"xbom:crypto.test/HMAC//SHA-1///mac/",
			cdx.CryptoAlgorithmProperties{Primitive: cdx.CryptoPrimitiveMAC, AlgorithmFamily: "HMAC", CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionTag}},
		},
		{
			"X25519",
			report.CryptoAsset{Algorithm: "X25519", Operation: "key-agree"},
			"xbom:crypto.test/X25519/////key-agree/",
			cdx.CryptoAlgorithmProperties{
				Primitive: cdx.CryptoPrimitiveKeyAgree, AlgorithmFamily: "ECDH", EllipticCurve: "other/Curve25519",
				CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionKeyderive}, NistQuantumSecurityLevel: intp(0),
			},
		},
		{
			"an unknown algorithm",
			report.CryptoAsset{Operation: "hash"},
			"xbom:crypto.test//////hash/",
			cdx.CryptoAlgorithmProperties{Primitive: cdx.CryptoPrimitiveUnknown, CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionDigest}},
		},
		{
			"a root key",
			report.CryptoAsset{Algorithm: "RSA", Parameter: "3072", Operation: "keygen", Root: true},
			"xbom:crypto.test/RSA/3072////keygen/root",
			cdx.CryptoAlgorithmProperties{
				Primitive: cdx.CryptoPrimitivePKE, ParameterSetIdentifier: "3072", CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionKeygen},
				ClassicalSecurityLevel: intp(128), NistQuantumSecurityLevel: intp(0),
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := tc.asset
			a.Occurrences = occ
			got := assetComponent(&report.Capability{ID: "crypto.test", Tags: []string{"cryptography"}}, &a, "")
			assert.Equal(t, tc.ref, got.BOMRef)
			assert.Equal(t, cdx.ComponentTypeCryptographicAsset, got.Type)
			assert.Equal(t, a.Label(), got.Name)
			require.NotNil(t, got.CryptoProperties)
			assert.Equal(t, cdx.CryptoAssetTypeAlgorithm, got.CryptoProperties.AssetType)
			assert.Equal(t, tc.want, *got.CryptoProperties.AlgorithmProperties)
			require.NotNil(t, got.Evidence)
			assert.Len(t, *got.Evidence.Occurrences, 2, "each call is in the evidence")
		})
	}
}

func TestAssetComponentProperties(t *testing.T) {
	a := report.CryptoAsset{Algorithm: "MD5", Operation: "hash", Library: "stdlib", Status: finding.CryptoBroken, Rule: "classical/md5"}
	got := assetComponent(&report.Capability{ID: "crypto.md5", Tags: []string{"cryptography", "weak"}}, &a, "nist-ir-8547")
	require.NotNil(t, got.Properties)
	assert.Equal(t, []cdx.Property{
		{Name: "safedep:tag", Value: "cryptography"},
		{Name: "safedep:tag", Value: "weak"},
		{Name: "safedep:crypto:library", Value: "stdlib"},
		{Name: "safedep:crypto:status", Value: "broken"},
		{Name: "safedep:crypto:rule", Value: "classical/md5"},
		{Name: "safedep:crypto:profile", Value: "nist-ir-8547"},
	}, *got.Properties)

	noProfile := assetComponent(&report.Capability{ID: "crypto.md5", Tags: []string{"cryptography"}}, &report.CryptoAsset{Algorithm: "MD5"}, "")
	assert.Equal(t, []cdx.Property{{Name: "safedep:tag", Value: "cryptography"}}, *noProfile.Properties)
}

func TestCapabilityWithNoAssetIsUnchanged(t *testing.T) {
	c := report.Capability{
		ID: "crypto.md5", Product: "MD5", Service: "MD5", Tags: []string{"cryptography", "hash", "weak"},
		Occurrences: []report.Occurrence{{File: "a.py", Line: 3, Callee: "hashlib//md5"}},
	}
	got := capabilityComponent(&c, "")
	assert.Nil(t, got.Components)

	withAssets := c
	withAssets.CryptoAssets = []report.CryptoAsset{{Algorithm: "MD5", Operation: "hash"}}
	parent := capabilityComponent(&withAssets, "")
	require.NotNil(t, parent.Components)
	assert.Len(t, *parent.Components, 1, "the assets nest under the capability")
	parent.Components = nil
	assert.Equal(t, got, parent, "the capability keeps its component")
}

func TestEachFamilyIsInTheRegistry(t *testing.T) {
	for alg, f := range cdxFamilies {
		assert.True(t, algorithmFamilies[f], "%s maps to %s, which the registry does not have", alg, f)
	}
	for _, f := range rsaFamilies {
		assert.True(t, algorithmFamilies[f], f)
	}
}
