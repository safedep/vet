package cyclonedx

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/finding"
	cryptonames "github.com/safedep/vet/v2/internal/crypto/names"
	"github.com/safedep/vet/v2/report"
)

func intp(n int) *int { return &n }

func TestAssetComponent(t *testing.T) {
	occ := []report.CryptoOccurrence{{Occurrence: report.Occurrence{File: "k.py", Line: 4, Column: 5, Callee: "rsa//generate_private_key"}}, {Occurrence: report.Occurrence{File: "k.py", Line: 9, Callee: "rsa//generate_private_key"}}}
	cases := []struct {
		name  string
		asset report.CryptoAsset
		ref   string
		cname string
		want  cdx.CryptoAlgorithmProperties
	}{
		{
			"an RSA key",
			report.CryptoAsset{Algorithm: "RSA", Parameter: "2048", Operation: "keygen"},
			"xbom:crypto.test/RSA/2048////keygen/", "RSA-2048",
			cdx.CryptoAlgorithmProperties{
				Primitive: cdx.CryptoPrimitivePKE, ParameterSetIdentifier: "2048", CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionKeygen},
				ClassicalSecurityLevel: intp(112), NistQuantumSecurityLevel: intp(0),
			},
		},
		{
			"an RSA key of unknown size",
			report.CryptoAsset{Algorithm: "RSA", Operation: "keygen"},
			"xbom:crypto.test/RSA/////keygen/", "RSA",
			cdx.CryptoAlgorithmProperties{Primitive: cdx.CryptoPrimitivePKE, CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionKeygen}, NistQuantumSecurityLevel: intp(0)},
		},
		{
			"an RSA signature with PSS",
			report.CryptoAsset{Algorithm: "RSA", Hash: "SHA-256", Padding: "PSS", Operation: "sign"},
			"xbom:crypto.test/RSA//SHA-256//PSS/sign/", "RSA-SHA-256",
			cdx.CryptoAlgorithmProperties{
				Primitive: cdx.CryptoPrimitiveSignature, AlgorithmFamily: "RSASSA-PSS", Padding: cdx.CryptoPaddingOther,
				CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionSign}, NistQuantumSecurityLevel: intp(0),
			},
		},
		{
			"RSA with PSS and no operation",
			report.CryptoAsset{Algorithm: "RSA", Padding: "PSS"},
			"xbom:crypto.test/RSA////PSS//", "RSA",
			cdx.CryptoAlgorithmProperties{Primitive: cdx.CryptoPrimitiveSignature, AlgorithmFamily: "RSASSA-PSS", Padding: cdx.CryptoPaddingOther, NistQuantumSecurityLevel: intp(0)},
		},
		{
			"RSA with OAEP and no operation",
			report.CryptoAsset{Algorithm: "RSA", Padding: "OAEP"},
			"xbom:crypto.test/RSA////OAEP//", "RSA",
			cdx.CryptoAlgorithmProperties{Primitive: cdx.CryptoPrimitivePKE, AlgorithmFamily: "RSAES-OAEP", Padding: cdx.CryptoPaddingOAEP, NistQuantumSecurityLevel: intp(0)},
		},
		{
			"an ECDSA key on a NIST curve",
			report.CryptoAsset{Algorithm: "ECDSA", Parameter: "P-256", Operation: "keygen"},
			"xbom:crypto.test/ECDSA/P-256////keygen/", "ECDSA-P-256",
			cdx.CryptoAlgorithmProperties{
				Primitive: cdx.CryptoPrimitiveSignature, AlgorithmFamily: "ECDSA", EllipticCurve: "nist/P-256",
				CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionKeygen}, ClassicalSecurityLevel: intp(128), NistQuantumSecurityLevel: intp(0),
			},
		},
		{
			"an ECDSA key on P-192",
			report.CryptoAsset{Algorithm: "ECDSA", Parameter: "P-192", Operation: "keygen"},
			"xbom:crypto.test/ECDSA/P-192////keygen/", "ECDSA-P-192",
			cdx.CryptoAlgorithmProperties{
				Primitive: cdx.CryptoPrimitiveSignature, AlgorithmFamily: "ECDSA", EllipticCurve: "nist/P-192",
				CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionKeygen}, NistQuantumSecurityLevel: intp(0),
			},
		},
		{
			"an ECDSA signature with SHA-1",
			report.CryptoAsset{Algorithm: "ECDSA", Parameter: "P-256", Hash: "SHA-1", Operation: "sign"},
			"xbom:crypto.test/ECDSA/P-256/SHA-1///sign/", "ECDSA-P-256-SHA-1",
			cdx.CryptoAlgorithmProperties{
				Primitive: cdx.CryptoPrimitiveSignature, AlgorithmFamily: "ECDSA", EllipticCurve: "nist/P-256",
				CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionSign}, ClassicalSecurityLevel: intp(128), NistQuantumSecurityLevel: intp(0),
			},
		},
		{
			"a generic EC key of unknown curve",
			report.CryptoAsset{Algorithm: "EC", Operation: "keygen"},
			"xbom:crypto.test/EC/////keygen/", "EC",
			cdx.CryptoAlgorithmProperties{Primitive: cdx.CryptoPrimitiveUnknown, CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionKeygen}, NistQuantumSecurityLevel: intp(0)},
		},
		{
			"a generic EC key agreement",
			report.CryptoAsset{Algorithm: "EC", Parameter: "P-384", Operation: "key-agree"},
			"xbom:crypto.test/EC/P-384////key-agree/", "EC-P-384",
			cdx.CryptoAlgorithmProperties{
				Primitive: cdx.CryptoPrimitiveKeyAgree, EllipticCurve: "nist/P-384", CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionKeyderive},
				ClassicalSecurityLevel: intp(192), NistQuantumSecurityLevel: intp(0),
			},
		},
		{
			"AES-256-GCM",
			report.CryptoAsset{Algorithm: "AES", Parameter: "256", Mode: "GCM", Operation: "encrypt"},
			"xbom:crypto.test/AES/256//GCM//encrypt/", "AES-256-GCM",
			cdx.CryptoAlgorithmProperties{
				Primitive: cdx.CryptoPrimitiveAE, AlgorithmFamily: "AES", ParameterSetIdentifier: "256", Mode: cdx.CryptoAlgorithmModeGCM,
				CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionEncrypt}, ClassicalSecurityLevel: intp(256), NistQuantumSecurityLevel: intp(5),
			},
		},
		{
			"AES-128-CCM",
			report.CryptoAsset{Algorithm: "AES", Parameter: "128", Mode: "CCM", Operation: "decrypt"},
			"xbom:crypto.test/AES/128//CCM//decrypt/", "AES-128-CCM",
			cdx.CryptoAlgorithmProperties{
				Primitive: cdx.CryptoPrimitiveAE, AlgorithmFamily: "AES", ParameterSetIdentifier: "128", Mode: cdx.CryptoAlgorithmModeCCM,
				CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionDecrypt}, ClassicalSecurityLevel: intp(128), NistQuantumSecurityLevel: intp(1),
			},
		},
		{
			"AES-CBC",
			report.CryptoAsset{Algorithm: "AES", Mode: "CBC", Padding: "PKCS7", Operation: "encrypt"},
			"xbom:crypto.test/AES///CBC/PKCS7/encrypt/", "AES-CBC",
			cdx.CryptoAlgorithmProperties{
				Primitive: cdx.CryptoPrimitiveBlockCipher, AlgorithmFamily: "AES", Mode: cdx.CryptoAlgorithmModeCBC, Padding: cdx.CryptoPaddingPKCS7,
				CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionEncrypt},
			},
		},
		{
			"SHA-256",
			report.CryptoAsset{Algorithm: "SHA-256", Operation: "hash"},
			"xbom:crypto.test/SHA-256/////hash/", "SHA-256",
			cdx.CryptoAlgorithmProperties{Primitive: cdx.CryptoPrimitiveHash, AlgorithmFamily: "SHA-2", ParameterSetIdentifier: "256", CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionDigest}},
		},
		{
			"HMAC with SHA-1",
			report.CryptoAsset{Algorithm: "HMAC", Hash: "SHA-1", Operation: "mac"},
			"xbom:crypto.test/HMAC//SHA-1///mac/", "HMAC-SHA-1",
			cdx.CryptoAlgorithmProperties{Primitive: cdx.CryptoPrimitiveMAC, AlgorithmFamily: "HMAC", CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionTag}},
		},
		{
			"PBKDF2 with SHA-256",
			report.CryptoAsset{Algorithm: "PBKDF2", Hash: "SHA-256", Operation: "kdf"},
			"xbom:crypto.test/PBKDF2//SHA-256///kdf/", "PBKDF2-SHA-256",
			cdx.CryptoAlgorithmProperties{Primitive: cdx.CryptoPrimitiveKDF, AlgorithmFamily: "PBKDF2", CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionKeyderive}},
		},
		{
			"X25519",
			report.CryptoAsset{Algorithm: "X25519", Operation: "key-agree"},
			"xbom:crypto.test/X25519/////key-agree/", "X25519",
			cdx.CryptoAlgorithmProperties{
				Primitive: cdx.CryptoPrimitiveKeyAgree, AlgorithmFamily: "ECDH", EllipticCurve: "other/Curve25519",
				CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionKeyderive}, NistQuantumSecurityLevel: intp(0),
			},
		},
		{
			"ML-KEM-768",
			report.CryptoAsset{Algorithm: "ML-KEM", Parameter: "ML-KEM-768", Operation: "keygen"},
			"xbom:crypto.test/ML-KEM/ML-KEM-768////keygen/", "ML-KEM-768",
			cdx.CryptoAlgorithmProperties{
				Primitive: cdx.CryptoPrimitiveKEM, AlgorithmFamily: "ML-KEM", ParameterSetIdentifier: "ML-KEM-768",
				CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionKeygen}, ClassicalSecurityLevel: intp(192), NistQuantumSecurityLevel: intp(3),
			},
		},
		{
			"an unknown algorithm",
			report.CryptoAsset{Operation: "hash"},
			"xbom:crypto.test//////hash/", "unknown",
			cdx.CryptoAlgorithmProperties{Primitive: cdx.CryptoPrimitiveUnknown, CryptoFunctions: &[]cdx.CryptoFunction{cdx.CryptoFunctionDigest}},
		},
		{
			"a root key",
			report.CryptoAsset{Algorithm: "RSA", Parameter: "3072", Operation: "keygen", Root: true},
			"xbom:crypto.test/RSA/3072////keygen/root", "RSA-3072",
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
			assert.Equal(t, tc.cname, got.Name)
			require.NotNil(t, got.CryptoProperties)
			assert.Equal(t, cdx.CryptoAssetTypeAlgorithm, got.CryptoProperties.AssetType)
			assert.Equal(t, tc.want, *got.CryptoProperties.AlgorithmProperties)
			require.NotNil(t, got.Evidence)
			assert.Len(t, *got.Evidence.Occurrences, 2, "each call is in the evidence")
		})
	}
}

// The tables below name the CycloneDX value of each canonical name of
// internal/crypto/names. A new canonical name fails the test until it gets
// a row.

func TestCryptoFunctionOfEachOperation(t *testing.T) {
	want := map[string]cdx.CryptoFunction{
		"keygen": cdx.CryptoFunctionKeygen, "sign": cdx.CryptoFunctionSign, "verify": cdx.CryptoFunctionVerify,
		"encrypt": cdx.CryptoFunctionEncrypt, "decrypt": cdx.CryptoFunctionDecrypt, "key-agree": cdx.CryptoFunctionKeyderive,
		"hash": cdx.CryptoFunctionDigest, "mac": cdx.CryptoFunctionTag, "kdf": cdx.CryptoFunctionKeyderive,
	}
	for _, op := range cryptonames.Operations() {
		w, ok := want[op]
		require.True(t, ok, "operation %s has no row", op)
		p := algorithmProperties(&report.CryptoAsset{Algorithm: "AES", Operation: op})
		require.NotNil(t, p.CryptoFunctions, op)
		assert.Equal(t, []cdx.CryptoFunction{w}, *p.CryptoFunctions, op)
	}
}

func TestModeOfEachCanonicalMode(t *testing.T) {
	want := map[string]cdx.CryptoAlgorithmMode{
		"ECB": cdx.CryptoAlgorithmModeECB, "CBC": cdx.CryptoAlgorithmModeCBC, "CFB": cdx.CryptoAlgorithmModeCFB,
		"CFB1": cdx.CryptoAlgorithmModeCFB, "CFB8": cdx.CryptoAlgorithmModeCFB, "OFB": cdx.CryptoAlgorithmModeOFB,
		"CTR": cdx.CryptoAlgorithmModeCTR, "GCM": cdx.CryptoAlgorithmModeGCM, "CCM": cdx.CryptoAlgorithmModeCCM,
		"OCB": cdx.CryptoAlgorithmModeOther, "XTS": cdx.CryptoAlgorithmModeOther, "EAX": cdx.CryptoAlgorithmModeOther,
		"SIV": cdx.CryptoAlgorithmModeOther, "GCM-SIV": cdx.CryptoAlgorithmModeOther,
	}
	ae := map[string]bool{"GCM": true, "CCM": true, "OCB": true, "EAX": true, "SIV": true, "GCM-SIV": true}
	for _, m := range cryptonames.Modes() {
		w, ok := want[m]
		require.True(t, ok, "mode %s has no row", m)
		p := algorithmProperties(&report.CryptoAsset{Algorithm: "AES", Mode: m})
		assert.Equal(t, w, p.Mode, m)
		wantPrimitive := cdx.CryptoPrimitiveBlockCipher
		if ae[m] {
			wantPrimitive = cdx.CryptoPrimitiveAE
		}
		assert.Equal(t, wantPrimitive, p.Primitive, m)
	}
}

func TestPaddingOfEachCanonicalPadding(t *testing.T) {
	want := map[string]cdx.CryptoPadding{
		"PKCS1v15": cdx.CryptoPaddingPKCS1v15, "OAEP": cdx.CryptoPaddingOAEP, "PSS": cdx.CryptoPaddingOther,
		"PKCS5": cdx.CryptoPaddingPKCS5, "PKCS7": cdx.CryptoPaddingPKCS7, "ISO10126": cdx.CryptoPaddingOther, "None": cdx.CryptoPaddingRaw,
	}
	for _, pd := range cryptonames.Paddings() {
		w, ok := want[pd]
		require.True(t, ok, "padding %s has no row", pd)
		assert.Equal(t, w, algorithmProperties(&report.CryptoAsset{Algorithm: "AES", Padding: pd}).Padding, pd)
	}
}

func TestCurveOfEachCanonicalCurve(t *testing.T) {
	want := map[string]string{
		"P-192": "nist/P-192", "P-224": "nist/P-224", "P-256": "nist/P-256", "P-384": "nist/P-384", "P-521": "nist/P-521",
		"Curve25519": "other/Curve25519", "Curve448": "other/Curve448", "secp256k1": "secg/secp256k1",
		"brainpoolP256r1": "brainpool/brainpoolP256r1", "brainpoolP384r1": "brainpool/brainpoolP384r1", "brainpoolP512r1": "brainpool/brainpoolP512r1",
	}
	enum := curveEnum(t)
	for _, c := range cryptonames.Curves() {
		w, ok := want[c]
		require.True(t, ok, "curve %s has no row", c)
		assert.Contains(t, enum, w, "the schema has no curve %s", w)
		p := algorithmProperties(&report.CryptoAsset{Algorithm: "ECDSA", Parameter: c})
		assert.Equal(t, w, p.EllipticCurve, c)
		assert.Empty(t, p.ParameterSetIdentifier, "a curve is not a parameter set: %s", c)
	}
	for alg, w := range map[string]string{"Ed25519": "other/Ed25519", "Ed448": "other/Ed448", "X25519": "other/Curve25519", "X448": "other/Curve448"} {
		assert.Contains(t, enum, w)
		assert.Equal(t, w, algorithmProperties(&report.CryptoAsset{Algorithm: alg}).EllipticCurve, alg)
	}
}

func TestCurveOutsideTheEnumerationIsAProperty(t *testing.T) {
	saved := curves["P-192"]
	delete(curves, "P-192")
	t.Cleanup(func() { curves["P-192"] = saved })
	a := report.CryptoAsset{Algorithm: "ECDSA", Parameter: "P-192"}
	got := assetComponent(&report.Capability{ID: "crypto.ecdsa"}, &a, "")
	assert.Empty(t, got.CryptoProperties.AlgorithmProperties.EllipticCurve)
	assert.Empty(t, got.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier)
	assert.Contains(t, *got.Properties, cdx.Property{Name: "safedep:crypto:curve", Value: "P-192"})
}

func TestFamilyOfEachCanonicalAlgorithm(t *testing.T) {
	want := map[string]string{
		"RSA": "", "DSA": "DSA", "DH": "FFDH", "ECDSA": "ECDSA", "ECDH": "ECDH", "EC": "", "EdDSA": "EdDSA",
		"Ed25519": "EdDSA", "Ed448": "EdDSA", "X25519": "ECDH", "X448": "ECDH", "X25519MLKEM768": "",
		"ML-KEM": "ML-KEM", "ML-DSA": "ML-DSA", "SLH-DSA": "SLH-DSA", "LMS": "LMS", "XMSS": "XMSS",
		"AES": "AES", "DES": "DES", "3DES": "3DES", "RC4": "RC4", "Blowfish": "Blowfish", "ChaCha20": "ChaCha20",
		"ChaCha20-Poly1305": "ChaCha20", "XChaCha20-Poly1305": "ChaCha20", "HMAC": "HMAC", "CMAC": "CMAC",
		"Poly1305": "Poly1305", "PBKDF2": "PBKDF2", "HKDF": "HKDF", "scrypt": "scrypt", "bcrypt": "bcrypt", "Argon2": "Argon2",
		"MD2": "MD2", "MD4": "MD4", "MD5": "MD5", "SHA-1": "SHA-1", "RIPEMD-160": "RIPEMD", "RC2": "RC2", "SHA-224": "SHA-2", "SHA-256": "SHA-2", "SHA-384": "SHA-2", "SHA-512": "SHA-2",
		"SHA-512/224": "SHA-2", "SHA-512/256": "SHA-2", "SHA3-224": "SHA-3", "SHA3-256": "SHA-3", "SHA3-384": "SHA-3",
		"SHA3-512": "SHA-3", "SHAKE128": "SHA-3", "SHAKE256": "SHA-3", "BLAKE2b": "BLAKE2", "BLAKE2s": "BLAKE2", "BLAKE3": "BLAKE3",
	}
	for _, alg := range cryptonames.Known() {
		w, ok := want[alg]
		require.True(t, ok, "algorithm %s has no row", alg)
		assert.Equal(t, w, assetFamily(&report.CryptoAsset{Algorithm: alg}), alg)
	}
}

func TestDigestLengthOfEachHash(t *testing.T) {
	want := map[string]string{
		"MD2": "128", "MD4": "128", "MD5": "128", "SHA-1": "160", "RIPEMD-160": "160", "SHA-224": "224", "SHA-256": "256", "SHA-384": "384", "SHA-512": "512",
		"SHA-512/224": "224", "SHA-512/256": "256", "SHA3-224": "224", "SHA3-256": "256", "SHA3-384": "384", "SHA3-512": "512",
		"SHAKE128": "128", "SHAKE256": "256", "BLAKE2b": "", "BLAKE2s": "", "BLAKE3": "",
	}
	for _, h := range cryptonames.Hashes() {
		w, ok := want[h]
		require.True(t, ok, "hash %s has no row", h)
		assert.Equal(t, w, algorithmProperties(&report.CryptoAsset{Algorithm: h}).ParameterSetIdentifier, h)
	}
}

func curveEnum(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "testdata", "cyclonedx-1.7", "cryptography-defs.schema.json"))
	require.NoError(t, err)
	var doc struct {
		Definitions struct {
			EllipticCurvesEnum struct {
				Enum []string `json:"enum"`
			} `json:"ellipticCurvesEnum"`
		} `json:"definitions"`
	}
	require.NoError(t, json.Unmarshal(data, &doc))
	require.NotEmpty(t, doc.Definitions.EllipticCurvesEnum.Enum)
	return doc.Definitions.EllipticCurvesEnum.Enum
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

	hmac := assetComponent(&report.Capability{ID: "crypto.hmac"}, &report.CryptoAsset{Algorithm: "HMAC", Hash: "SHA-256", Status: finding.CryptoUnknown}, "nist-ir-8547")
	assert.Equal(t, []cdx.Property{
		{Name: "safedep:crypto:hash", Value: "SHA-256"},
		{Name: "safedep:crypto:status", Value: "unknown"},
		{Name: "safedep:crypto:profile", Value: "nist-ir-8547"},
	}, *hmac.Properties, "the hash is a property, and an unknown status has no rule")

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

func TestAssetComponentKeepsTheCountOfACutScan(t *testing.T) {
	a := report.CryptoAsset{
		Algorithm: "MD5", Operation: "hash", OccurrenceCount: 5000,
		Occurrences: []report.CryptoOccurrence{{Occurrence: report.Occurrence{File: "a.py", Line: 1}}},
	}
	got := assetComponent(&report.Capability{ID: "crypto.md5"}, &a, "")
	assert.Contains(t, *got.Properties, cdx.Property{Name: "safedep:crypto:occurrences", Value: "5000"})
}
