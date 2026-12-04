package cyclonedx

import (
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
	"GCM": cdx.CryptoAlgorithmModeGCM, "CFB": cdx.CryptoAlgorithmModeCFB, "OFB": cdx.CryptoAlgorithmModeOFB,
	"CTR": cdx.CryptoAlgorithmModeCTR,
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
	"P-224": "nist/P-224", "P-256": "nist/P-256", "P-384": "nist/P-384", "P-521": "nist/P-521",
	"Curve25519": "other/Curve25519", "Curve448": "other/Curve448", "secp256k1": "secg/secp256k1",
	"brainpoolP256r1": "brainpool/brainpoolP256r1", "brainpoolP384r1": "brainpool/brainpoolP384r1",
	"brainpoolP512r1": "brainpool/brainpoolP512r1", "Ed25519": "other/Ed25519", "Ed448": "other/Ed448",
}

// assetComponent describes one crypto asset of a capability. The
// reference is xbom:<signature id>/<asset key with "/" between the
// parts>, and the evidence holds each call of the asset.
func assetComponent(c *report.Capability, a *report.CryptoAsset, profile string) cdx.Component {
	occurrences := make([]cdx.EvidenceOccurrence, 0, len(a.Occurrences))
	for _, o := range a.Occurrences {
		occurrences = append(occurrences, occurrence(o.Occurrence))
	}
	props := tagProperties(c)
	if a.Library != "" {
		props = append(props, cdx.Property{Name: "safedep:crypto:library", Value: a.Library})
	}
	if a.Status != "" {
		props = append(props,
			cdx.Property{Name: "safedep:crypto:status", Value: string(a.Status)},
			cdx.Property{Name: "safedep:crypto:rule", Value: a.Rule},
			cdx.Property{Name: "safedep:crypto:profile", Value: profile})
	}
	return cdx.Component{
		BOMRef: "xbom:" + c.ID + "/" + strings.ReplaceAll(a.Key(), "|", "/"),
		Type:   cdx.ComponentTypeCryptographicAsset, Name: a.Label(),
		CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeAlgorithm, AlgorithmProperties: algorithmProperties(a)},
		Evidence:         codeEvidence(occurrences),
		Properties:       &props,
	}
}

// algorithmProperties are the CycloneDX facts of an asset: the primitive,
// the family of the registry, the parameter or the curve, the mode, the
// padding, the function and the security levels that vet knows.
func algorithmProperties(a *report.CryptoAsset) *cdx.CryptoAlgorithmProperties {
	p := &cdx.CryptoAlgorithmProperties{Primitive: primitive(a), AlgorithmFamily: assetFamily(a)}
	curve := a.Parameter
	if own := cryptonames.OwnCurve(a.Algorithm); own != "" {
		curve = own
		if c, ok := cryptonames.Curve(own); ok {
			curve = c
		}
	}
	switch id, ok := curves[curve]; {
	case ok:
		p.EllipticCurve = id
	case a.Parameter != "" && !cryptonames.IsCurve(a.Parameter):
		p.ParameterSetIdentifier = a.Parameter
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

// primitive is the CycloneDX primitive of an asset. RSA and EC have one
// for each operation.
func primitive(a *report.CryptoAsset) cdx.CryptoPrimitive {
	if p := cryptonames.Primitive(a.Algorithm); p != "" {
		return cdx.CryptoPrimitive(p)
	}
	switch {
	case a.Algorithm == "RSA" && (a.Operation == "sign" || a.Operation == "verify"):
		return cdx.CryptoPrimitiveSignature
	case a.Algorithm == "RSA":
		return cdx.CryptoPrimitivePKE
	case a.Algorithm == "EC" && (a.Operation == "sign" || a.Operation == "verify"):
		return cdx.CryptoPrimitiveSignature
	case a.Algorithm == "EC" && a.Operation == "key-agree":
		return cdx.CryptoPrimitiveKeyAgree
	}
	return cdx.CryptoPrimitiveUnknown
}
