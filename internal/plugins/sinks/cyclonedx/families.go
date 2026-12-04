package cyclonedx

import "github.com/safedep/vet/v2/report"

// algorithmFamilies are the algorithm families of the CycloneDX 1.7
// cryptography registry. A family must be one of them, so an algorithm
// such as RSA, which the registry names only by scheme, has no family.
var algorithmFamilies = map[string]bool{
	"3DES": true, "3GPP-XOR": true, "A5/1": true, "A5/2": true, "AES": true, "ARIA": true, "Argon2": true,
	"Ascon": true, "BLAKE2": true, "BLAKE3": true, "BLS": true, "Blowfish": true, "CAMELLIA": true,
	"CAST5": true, "CAST6": true, "CMAC": true, "CMEA": true, "CTR_DRBG": true, "ChaCha": true,
	"ChaCha20": true, "DES": true, "DSA": true, "ECDH": true, "ECDSA": true, "ECIES": true, "EdDSA": true,
	"ElGamal": true, "FFDH": true, "Fortuna": true, "GOST": true, "HC": true, "HKDF": true, "HMAC": true,
	"HMAC_DRBG": true, "HPKE": true, "Hash_DRBG": true, "IDEA": true, "IKE-PRF": true, "J-PAKE": true,
	"LMS": true, "MD2": true, "MD4": true, "MD5": true, "MILENAGE": true, "ML-DSA": true, "ML-KEM": true,
	"MQV": true, "OPAQUE": true, "PBES1": true, "PBES2": true, "PBKDF1": true, "PBKDF2": true, "PBMAC1": true,
	"Poly1305": true, "RABBIT": true, "RC2": true, "RC4": true, "RC5": true, "RC6": true, "RIPEMD": true,
	"RSAES-OAEP": true, "RSAES-PKCS1": true, "RSASSA-PKCS1": true, "RSASSA-PSS": true, "SEED": true,
	"SHA-1": true, "SHA-2": true, "SHA-3": true, "SLH-DSA": true, "SM2": true, "SM3": true, "SM4": true,
	"SM9": true, "SNOW3G": true, "SP800-108": true, "SPAKE2": true, "SPAKE2PLUS": true, "SRP": true,
	"Salsa20": true, "Serpent": true, "SipHash": true, "Skipjack": true, "TUAK": true, "Twofish": true,
	"UMAC": true, "Whirlpool": true, "X3DH": true, "XMSS": true, "Yarrow": true, "ZUC": true, "bcrypt": true,
	"scrypt": true, "yescrypt": true,
}

// cdxFamilies maps a canonical algorithm of vet to its family in the
// registry, when the two names differ.
var cdxFamilies = map[string]string{
	"SHA-224": "SHA-2", "SHA-256": "SHA-2", "SHA-384": "SHA-2", "SHA-512": "SHA-2", "SHA-512/224": "SHA-2", "SHA-512/256": "SHA-2",
	"SHA3-224": "SHA-3", "SHA3-256": "SHA-3", "SHA3-384": "SHA-3", "SHA3-512": "SHA-3", "SHAKE128": "SHA-3", "SHAKE256": "SHA-3",
	"BLAKE2b": "BLAKE2", "BLAKE2s": "BLAKE2", "Ed25519": "EdDSA", "Ed448": "EdDSA", "X25519": "ECDH", "X448": "ECDH",
	"DH": "FFDH", "RIPEMD-160": "RIPEMD", "ChaCha20-Poly1305": "ChaCha20", "XChaCha20-Poly1305": "ChaCha20",
}

// rsaFamilies are the RSA schemes of the registry, by operation and
// padding. PSS and OAEP name their scheme with no operation. The registry
// has no family for RSA alone.
var rsaFamilies = map[[2]string]string{
	{"sign", "PSS"}: "RSASSA-PSS", {"verify", "PSS"}: "RSASSA-PSS",
	{"sign", "PKCS1v15"}: "RSASSA-PKCS1", {"verify", "PKCS1v15"}: "RSASSA-PKCS1",
	{"encrypt", "OAEP"}: "RSAES-OAEP", {"decrypt", "OAEP"}: "RSAES-OAEP",
	{"encrypt", "PKCS1v15"}: "RSAES-PKCS1", {"decrypt", "PKCS1v15"}: "RSAES-PKCS1",
	{"", "PSS"}: "RSASSA-PSS", {"", "OAEP"}: "RSAES-OAEP",
}

// assetFamily is the registry family of an asset, or "".
func assetFamily(a *report.CryptoAsset) string {
	f := a.Algorithm
	if a.Algorithm == "RSA" {
		f = rsaFamilies[[2]string{a.Operation, a.Padding}]
	} else if mapped, ok := cdxFamilies[a.Algorithm]; ok {
		f = mapped
	}
	if algorithmFamilies[f] {
		return f
	}
	return ""
}
