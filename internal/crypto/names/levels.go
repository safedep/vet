package names

// primitives are the CycloneDX 1.7 primitives of the algorithms that have
// one primitive. RSA has none: it signs or it encrypts, so its primitive
// comes from the operation. EC has none for the same reason.
var primitives = map[string]string{
	"DSA": "signature", "ECDSA": "signature", "EdDSA": "signature", "Ed25519": "signature", "Ed448": "signature",
	"ML-DSA": "signature", "SLH-DSA": "signature", "LMS": "signature", "XMSS": "signature",
	"DH": "key-agree", "ECDH": "key-agree", "X25519": "key-agree", "X448": "key-agree",
	"ML-KEM": "kem", "X25519MLKEM768": "kem",
	"AES": "block-cipher", "DES": "block-cipher", "3DES": "block-cipher", "Blowfish": "block-cipher", "RC2": "block-cipher",
	"RC4": "stream-cipher", "ChaCha20": "stream-cipher",
	"ChaCha20-Poly1305": "ae", "XChaCha20-Poly1305": "ae",
	"HMAC": "mac", "CMAC": "mac", "Poly1305": "mac",
	"PBKDF2": "kdf", "HKDF": "kdf", "scrypt": "kdf", "bcrypt": "kdf", "Argon2": "kdf",
	"SHAKE128": "xof", "SHAKE256": "xof",
}

// Primitive returns the CycloneDX primitive of an algorithm, or "" when
// the algorithm has no one primitive.
func Primitive(algorithm string) string {
	if p, ok := primitives[algorithm]; ok {
		return p
	}
	if _, ok := hashes.lookup(algorithm); ok {
		return "hash"
	}
	return ""
}

type level struct{ classical, quantum int }

// levels hold the security levels of an algorithm and a parameter. The
// classical levels come from NIST SP 800-57 Part 1 Rev. 5, Table 2: only
// the exact key sizes of the table, and the NIST curves by the size of
// their order. The quantum categories and the classical levels of ML-KEM
// and ML-DSA come from NIST IR 8547, Tables 1, 3, 5 and 6. A hash has no
// level: SP 800-57 and IR 8547 give it one level for collisions and one
// for preimages, and the use decides which one applies.
var levels = map[string]map[string]level{
	"AES":    {"128": {128, 1}, "192": {192, 3}, "256": {256, 5}},
	"ML-KEM": {"ML-KEM-512": {128, 1}, "ML-KEM-768": {192, 3}, "ML-KEM-1024": {256, 5}},
	"ML-DSA": {"ML-DSA-44": {128, 2}, "ML-DSA-65": {192, 3}, "ML-DSA-87": {256, 5}},
}

var finiteField = map[string]int{"2048": 112, "3072": 128, "7680": 192, "15360": 256}

var nistCurves = map[string]int{"P-224": 112, "P-256": 128, "P-384": 192, "P-521": 256}

// quantumVulnerable are the public key algorithms that a quantum computer
// breaks, as NIST IR 8547 says of quantum-vulnerable public-key
// cryptography. They meet no security category.
var quantumVulnerable = map[string]bool{
	"RSA": true, "DSA": true, "DH": true, "ECDSA": true, "ECDH": true, "EC": true, "EdDSA": true,
	"Ed25519": true, "Ed448": true, "X25519": true, "X448": true,
}

// ClassicalLevel returns the classical security strength in bits of an
// algorithm with a parameter.
func ClassicalLevel(algorithm, parameter string) (int, bool) {
	switch algorithm {
	case "RSA", "DSA", "DH":
		n, ok := finiteField[parameter]
		return n, ok
	case "ECDSA", "ECDH", "EC":
		n, ok := nistCurves[parameter]
		return n, ok
	}
	l, ok := levels[algorithm][parameter]
	return l.classical, ok
}

// QuantumLevel returns the NIST post-quantum security category of an
// algorithm with a parameter. 0 means that the algorithm meets no
// category, the CycloneDX meaning of nistQuantumSecurityLevel 0.
func QuantumLevel(algorithm, parameter string) (int, bool) {
	if quantumVulnerable[algorithm] {
		return 0, true
	}
	l, ok := levels[algorithm][parameter]
	return l.quantum, ok
}
