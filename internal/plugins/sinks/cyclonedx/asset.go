package cyclonedx

import (
	"strconv"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"

	cryptonames "github.com/safedep/vet/v2/internal/crypto/names"
	"github.com/safedep/vet/v2/report"
)

// cryptoFunctions are the CycloneDX crypto functions of each operation.
var cryptoFunctions = map[string]cdx.CryptoFunction{
	"keygen": cdx.CryptoFunctionKeygen, "sign": cdx.CryptoFunctionSign, "verify": cdx.CryptoFunctionVerify,
	"encrypt": cdx.CryptoFunctionEncrypt, "decrypt": cdx.CryptoFunctionDecrypt, "hash": cdx.CryptoFunctionDigest,
	"mac": cdx.CryptoFunctionTag, "kdf": cdx.CryptoFunctionKeyderive, "key-agree": cdx.CryptoFunctionKeyderive,
}

// modes are the CycloneDX modes of the canonical modes of vet. Another mode
// is other.
var modes = map[string]cdx.CryptoAlgorithmMode{
	"CBC": cdx.CryptoAlgorithmModeCBC, "ECB": cdx.CryptoAlgorithmModeECB, "CCM": cdx.CryptoAlgorithmModeCCM,
	"GCM": cdx.CryptoAlgorithmModeGCM, "CFB": cdx.CryptoAlgorithmModeCFB, "CFB1": cdx.CryptoAlgorithmModeCFB,
	"CFB8": cdx.CryptoAlgorithmModeCFB, "OFB": cdx.CryptoAlgorithmModeOFB, "CTR": cdx.CryptoAlgorithmModeCTR,
}

// aeModes make a block cipher an authenticated encryption, as the
// CycloneDX registry gives the primitive ae for AES-GCM and AES-CCM.
var aeModes = map[string]bool{"GCM": true, "CCM": true, "OCB": true, "EAX": true, "SIV": true, "GCM-SIV": true}

// digestBits are the digest lengths of the hashes with one length. The
// CycloneDX parameterSetIdentifier of a hash is its digest length.
var digestBits = map[string]string{
	"MD2": "128", "MD4": "128", "MD5": "128", "SHA-1": "160", "RIPEMD-160": "160", "SHA-224": "224", "SHA-256": "256", "SHA-384": "384", "SHA-512": "512",
	"SHA-512/224": "224", "SHA-512/256": "256", "SHA3-224": "224", "SHA3-256": "256", "SHA3-384": "384",
	"SHA3-512": "512", "SHAKE128": "128", "SHAKE256": "256",
}

// paddings are the CycloneDX paddings of the canonical paddings of vet.
// Another padding, as PSS, is other.
var paddings = map[string]cdx.CryptoPadding{
	"PKCS5": cdx.CryptoPaddingPKCS5, "PKCS7": cdx.CryptoPaddingPKCS7, "PKCS1v15": cdx.CryptoPaddingPKCS1v15,
	"OAEP": cdx.CryptoPaddingOAEP, "None": cdx.CryptoPaddingRaw,
}

// curves are the CycloneDX elliptic curve ids of the canonical curves of
// vet, from the enumeration of cryptography-defs.schema.json.
var curves = map[string]string{
	"P-192": "nist/P-192", "P-224": "nist/P-224", "P-256": "nist/P-256", "P-384": "nist/P-384", "P-521": "nist/P-521",
	"Curve25519": "other/Curve25519", "Curve448": "other/Curve448", "secp256k1": "secg/secp256k1",
	"brainpoolP256r1": "brainpool/brainpoolP256r1", "brainpoolP384r1": "brainpool/brainpoolP384r1",
	"brainpoolP512r1": "brainpool/brainpoolP512r1", "Ed25519": "other/Ed25519", "Ed448": "other/Ed448",
}

// assetComponent describes one crypto asset of a capability. The
// reference is xbom:<signature id>/<asset key with "/" between the
// parts>, and the evidence holds each call of the asset.
func assetComponent(c *report.Capability, a *report.CryptoAsset, profile string) cdx.Component {
	shown := a.Occurrences[:min(len(a.Occurrences), report.MaxReportOccurrences)]
	occurrences := make([]cdx.EvidenceOccurrence, 0, len(shown))
	for _, o := range shown {
		occurrences = append(occurrences, occurrence(o.Occurrence))
	}
	props := tagProperties(c)
	add := func(name, value string) {
		if value != "" {
			props = append(props, cdx.Property{Name: name, Value: value})
		}
	}
	if n := max(a.OccurrenceCount, len(a.Occurrences)); n > len(shown) {
		add("safedep:crypto:occurrences", strconv.Itoa(n))
	}
	add("safedep:crypto:library", a.Library)
	add("safedep:crypto:hash", a.Hash)
	if curve := assetCurve(a); curve != "" && curves[curve] == "" {
		add("safedep:crypto:curve", curve)
	}
	if a.Status != "" {
		add("safedep:crypto:status", string(a.Status))
		add("safedep:crypto:rule", a.Rule)
		add("safedep:crypto:profile", profile)
	}
	return cdx.Component{
		BOMRef: "xbom:" + c.ID + "/" + strings.ReplaceAll(a.Key(), "|", "/"),
		Type:   cdx.ComponentTypeCryptographicAsset, Name: assetName(a),
		CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeAlgorithm, AlgorithmProperties: algorithmProperties(a)},
		Evidence:         codeEvidence(occurrences),
		Properties:       &props,
	}
}

// assetName is the algorithm with the parameter, the mode and the hash
// that vet knows, as RSA-2048, AES-256-GCM or HMAC-SHA-256. The parts
// follow the order of the CycloneDX registry patterns. An asset with no
// algorithm is unknown.
func assetName(a *report.CryptoAsset) string {
	if a.Algorithm == "" {
		return "unknown"
	}
	parts := []string{a.Algorithm}
	switch {
	case a.Parameter == "":
	case strings.HasPrefix(a.Parameter, a.Algorithm):
		parts = []string{a.Parameter}
	default:
		parts = append(parts, a.Parameter)
	}
	for _, p := range []string{a.Mode, a.Hash} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, "-")
}

// assetCurve is the canonical curve of an asset, or "".
func assetCurve(a *report.CryptoAsset) string {
	if own := cryptonames.OwnCurve(a.Algorithm); own != "" {
		if c, ok := cryptonames.Curve(own); ok {
			return c
		}
		return own
	}
	if cryptonames.IsCurve(a.Parameter) {
		return a.Parameter
	}
	return ""
}

// algorithmProperties are the CycloneDX facts of an asset: the primitive,
// the family of the registry, the parameter or the curve, the mode, the
// padding, the function and the security levels that vet knows.
func algorithmProperties(a *report.CryptoAsset) *cdx.CryptoAlgorithmProperties {
	p := &cdx.CryptoAlgorithmProperties{Primitive: primitive(a), AlgorithmFamily: assetFamily(a)}
	switch curve := assetCurve(a); {
	case curve != "":
		p.EllipticCurve = curves[curve]
	case a.Parameter != "":
		p.ParameterSetIdentifier = a.Parameter
	default:
		p.ParameterSetIdentifier = digestBits[a.Algorithm]
	}
	if a.Mode != "" {
		p.Mode = cdx.CryptoAlgorithmModeOther
		if m, ok := modes[a.Mode]; ok {
			p.Mode = m
		}
	}
	if a.Padding != "" {
		p.Padding = cdx.CryptoPaddingOther
		if pd, ok := paddings[a.Padding]; ok {
			p.Padding = pd
		}
	}
	if f, ok := cryptoFunctions[a.Operation]; ok {
		p.CryptoFunctions = &[]cdx.CryptoFunction{f}
	}
	if n, ok := cryptonames.ClassicalLevel(a.Algorithm, a.Parameter); ok {
		p.ClassicalSecurityLevel = &n
	}
	if n, ok := cryptonames.QuantumLevel(a.Algorithm, a.Parameter); ok {
		p.NistQuantumSecurityLevel = &n
	}
	return p
}

// primitive is the CycloneDX primitive of an asset. A block cipher in an
// authenticated mode is ae. RSA and EC have one primitive for each
// operation, and an RSA padding also names it.
func primitive(a *report.CryptoAsset) cdx.CryptoPrimitive {
	signs := a.Operation == "sign" || a.Operation == "verify"
	switch p := cdx.CryptoPrimitive(cryptonames.Primitive(a.Algorithm)); {
	case p == cdx.CryptoPrimitiveBlockCipher && aeModes[a.Mode]:
		return cdx.CryptoPrimitiveAE
	case p != "":
		return p
	case a.Algorithm == "RSA" && (signs || a.Padding == "PSS"):
		return cdx.CryptoPrimitiveSignature
	case a.Algorithm == "RSA":
		return cdx.CryptoPrimitivePKE
	case a.Algorithm == "EC" && signs:
		return cdx.CryptoPrimitiveSignature
	case a.Algorithm == "EC" && a.Operation == "key-agree":
		return cdx.CryptoPrimitiveKeyAgree
	}
	return cdx.CryptoPrimitiveUnknown
}
