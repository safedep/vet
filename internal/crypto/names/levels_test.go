package names

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPrimitive(t *testing.T) {
	cases := map[string]string{
		"MD5":                "hash",
		"SHA-256":            "hash",
		"SHAKE256":           "xof",
		"HMAC":               "mac",
		"AES":                "block-cipher",
		"3DES":               "block-cipher",
		"RC4":                "stream-cipher",
		"ChaCha20":           "stream-cipher",
		"ChaCha20-Poly1305":  "ae",
		"ECDSA":              "signature",
		"Ed25519":            "signature",
		"ML-DSA":             "signature",
		"ECDH":               "key-agree",
		"X25519":             "key-agree",
		"ML-KEM":             "kem",
		"PBKDF2":             "kdf",
		"RSA":                "",
		"EC":                 "",
		"XChaCha20-Poly1305": "ae",
		"nope":               "",
	}
	for a, want := range cases {
		assert.Equal(t, want, Primitive(a), a)
	}
}

func TestEachKnownAlgorithmHasAPrimitiveOrIsRSA(t *testing.T) {
	for _, a := range Known() {
		if a == "RSA" || a == "EC" {
			continue
		}
		assert.NotEmpty(t, Primitive(a), a)
	}
}

func TestClassicalLevel(t *testing.T) {
	cases := []struct {
		algorithm, parameter string
		want                 int
		ok                   bool
	}{
		{"AES", "128", 128, true},
		{"AES", "256", 256, true},
		{"AES", "", 0, false},
		{"RSA", "2048", 112, true},
		{"RSA", "3072", 128, true},
		{"RSA", "15360", 256, true},
		{"RSA", "4096", 0, false},
		{"RSA", "1024", 0, false},
		{"DH", "3072", 128, true},
		{"DSA", "2048", 112, true},
		{"ECDSA", "P-256", 128, true},
		{"ECDH", "P-384", 192, true},
		{"ECDSA", "P-521", 256, true},
		{"ECDSA", "P-224", 112, true},
		{"EC", "P-256", 128, true},
		{"ECDSA", "secp256k1", 0, false},
		{"Ed25519", "", 0, false},
		{"ML-KEM", "ML-KEM-768", 192, true},
		{"ML-DSA", "ML-DSA-44", 128, true},
		{"SHA-256", "", 0, false},
		{"MD5", "", 0, false},
	}
	for _, c := range cases {
		got, ok := ClassicalLevel(c.algorithm, c.parameter)
		assert.Equal(t, c.ok, ok, "%s %s", c.algorithm, c.parameter)
		assert.Equal(t, c.want, got, "%s %s", c.algorithm, c.parameter)
	}
}

func TestQuantumLevel(t *testing.T) {
	cases := []struct {
		algorithm, parameter string
		want                 int
		ok                   bool
	}{
		{"AES", "128", 1, true},
		{"AES", "192", 3, true},
		{"AES", "256", 5, true},
		{"AES", "", 0, false},
		{"ML-KEM", "ML-KEM-512", 1, true},
		{"ML-KEM", "ML-KEM-1024", 5, true},
		{"ML-DSA", "ML-DSA-44", 2, true},
		{"ML-DSA", "ML-DSA-87", 5, true},
		{"ML-KEM", "", 0, false},
		{"RSA", "2048", 0, true},
		{"RSA", "", 0, true},
		{"ECDSA", "P-384", 0, true},
		{"EC", "P-256", 0, true},
		{"X25519", "", 0, true},
		{"Ed25519", "", 0, true},
		{"DH", "", 0, true},
		{"SHA-256", "", 0, false},
		{"HMAC", "", 0, false},
	}
	for _, c := range cases {
		got, ok := QuantumLevel(c.algorithm, c.parameter)
		assert.Equal(t, c.ok, ok, "%s %s", c.algorithm, c.parameter)
		assert.Equal(t, c.want, got, "%s %s", c.algorithm, c.parameter)
	}
}
