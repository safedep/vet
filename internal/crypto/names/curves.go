package names

import "strconv"

var curves = newTable([][]string{
	{"P-192", "secp192r1", "prime192v1"},
	{"P-224", "secp224r1"},
	{"P-256", "secp256r1", "prime256v1"},
	{"P-384", "secp384r1"},
	{"P-521", "secp521r1"},
	{"secp256k1"},
	{"brainpoolP256r1"},
	{"brainpoolP384r1"},
	{"brainpoolP512r1"},
}, nil,
	"ec", "cryptography.hazmat.primitives.asymmetric.ec",
	"elliptic", "crypto.elliptic",
	"ecdh", "crypto.ecdh",
)

// Curve returns the canonical name of an elliptic curve.
func Curve(s string) (string, bool) { return curves.lookup(s) }

// Curves returns every canonical curve name.
func Curves() []string { return append([]string(nil), curves.canonical...) }

// IsCurve reports whether a parameter is the canonical name of a curve.
func IsCurve(parameter string) bool {
	got, ok := curves.lookup(parameter)
	return ok && got == parameter
}

// ownCurve are the algorithms that fix their curve, so their name is
// also their curve.
var ownCurve = map[string]bool{"X25519": true, "X448": true, "Ed25519": true, "Ed448": true}

// OwnCurve returns the algorithm when it fixes its curve, as X25519, and
// "" for any other algorithm.
func OwnCurve(algorithm string) string {
	if ownCurve[algorithm] {
		return algorithm
	}
	return ""
}

// KeyBits returns the bits of a key size parameter, as 2048. It returns 0
// for a curve, a parameter set or a value that is not a positive decimal
// number.
func KeyBits(parameter string) int {
	n, err := strconv.Atoi(parameter)
	if err != nil || n <= 0 || strconv.Itoa(n) != parameter {
		return 0
	}
	return n
}
