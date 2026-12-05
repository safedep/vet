package names

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

type nameCase struct {
	in   string
	want string
}

func assertNames(t *testing.T, f func(string) (string, bool), cases []nameCase) {
	t.Helper()
	for _, c := range cases {
		got, ok := f(c.in)
		assert.True(t, ok, "%q is not known", c.in)
		assert.Equal(t, c.want, got, c.in)
	}
}

func TestAlgorithmSpellings(t *testing.T) {
	assertNames(t, Algorithm, []nameCase{
		{"RSA", "RSA"},
		{"rsa", "RSA"},
		{"ECDSA", "ECDSA"},
		{"ed25519", "Ed25519"},
		{"Ed448", "Ed448"},
		{"x25519", "X25519"},
		{"DiffieHellman", "DH"},
		{"DESede", "3DES"},
		{"TripleDES", "3DES"},
		{"ARCFOUR", "RC4"},
		{"chacha20-poly1305", "ChaCha20-Poly1305"},
		{"md5", "MD5"},
		{"SHA1", "SHA-1"},
		{"hashlib.sha256", "SHA-256"},
		{"HMAC", "HMAC"},
		{"ML-KEM", "ML-KEM"},
		{"EC", "EC"},
		{"XChaCha20-Poly1305", "XChaCha20-Poly1305"},
	})
}

func TestCurveAliases(t *testing.T) {
	assertNames(t, Curve, []nameCase{
		{"ec.SECP256R1()", "P-256"},
		{"cryptography//hazmat//primitives//asymmetric//ec//SECP256R1", "P-256"},
		{"elliptic.P256()", "P-256"},
		{"crypto//elliptic//P256", "P-256"},
		{"crypto//ecdh//P384", "P-384"},
		{"prime256v1", "P-256"},
		{"secp256r1", "P-256"},
		{"P-256", "P-256"},
		{"secp384r1", "P-384"},
		{"P-521", "P-521"},
		{"secp256k1", "secp256k1"},
		{"ec.SECP256K1", "secp256k1"},
		{"brainpoolP256r1", "brainpoolP256r1"},
		{"NIST P-256", "P-256"},
		{"nistp256", "P-256"},
		{"NIST P-384", "P-384"},
		{"nistp384", "P-384"},
		{"nistp521", "P-521"},
		{"X25519", "Curve25519"},
		{"Curve25519", "Curve25519"},
		{"ecdh.X25519()", "Curve25519"},
		{"crypto//ecdh//X25519", "Curve25519"},
		{"X448", "Curve448"},
	})
}

func TestHashSpellings(t *testing.T) {
	assertNames(t, Hash, []nameCase{
		{"sha1", "SHA-1"},
		{"SHA-1", "SHA-1"},
		{"SHA1", "SHA-1"},
		{"sha256", "SHA-256"},
		{"SHA-512/256", "SHA-512/256"},
		{"sha512_256", "SHA-512/256"},
		{"sha3_256", "SHA3-256"},
		{"shake_128", "SHAKE128"},
		{"blake2b", "BLAKE2b"},
		{"blake2b512", "BLAKE2b"},
		{"BLAKE2B-512", "BLAKE2b"},
		{"BLAKE2s256", "BLAKE2s"},
		{"hashlib.sha1", "SHA-1"},
		{"hashlib//md5", "MD5"},
		{"crypto//sha1//New", "SHA-1"},
		{"sha256.New", "SHA-256"},
		{"crypto//sha512//New384", "SHA-384"},
		{"crypto//SHA256", "SHA-256"},
		{"cryptography//hazmat//primitives//hashes//SHA256", "SHA-256"},
		{"Crypto//Hash//SHA256", "SHA-256"},
		{"Cryptodome//Hash//SHA256", "SHA-256"},
		{"hashes.SHA1()", "SHA-1"},
		{"@noble//hashes//sha256//sha256", "SHA-256"},
		{"@noble//hashes//sha2.js//sha384", "SHA-384"},
		{"@noble//hashes//sha3//sha3_256", "SHA3-256"},
		{"@noble//hashes//legacy//md5", "MD5"},
	})
}

func TestModeAndPaddingSpellings(t *testing.T) {
	assertNames(t, Mode, []nameCase{
		{"ECB", "ECB"},
		{"gcm", "GCM"},
		{"MODE_CBC", "CBC"},
		{"AES.MODE_ECB", "ECB"},
		{"Crypto//Cipher//AES//MODE_ECB", "ECB"},
		{"Cryptodome//Cipher//AES//MODE_ECB", "ECB"},
		{"Cryptodome//Cipher//DES//MODE_CBC", "CBC"},
		{"Cryptodome//Cipher//DES3//MODE_CBC", "CBC"},
		{"Cryptodome//Cipher//Blowfish//MODE_ECB", "ECB"},
		{"Cryptodome//Cipher//ARC2//MODE_CFB", "CFB"},
		{"cryptography//hazmat//primitives//ciphers//modes//GCM", "GCM"},
		{"modes.CTR", "CTR"},
	})
	assertNames(t, Padding, []nameCase{
		{"PKCS1v15", "PKCS1v15"},
		{"PKCS1Padding", "PKCS1v15"},
		{"padding.OAEP", "OAEP"},
		{"OAEPWithSHA-256AndMGF1Padding", "OAEP"},
		{"PSS", "PSS"},
		{"PKCS5Padding", "PKCS5"},
		{"NoPadding", "None"},
	})
}

func TestHybridIsItsOwnAlgorithm(t *testing.T) {
	got, ok := Algorithm("X25519MLKEM768")
	assert.True(t, ok)
	assert.Equal(t, "X25519MLKEM768", got)
	assert.NotEqual(t, "X25519", got)
	got, ok = Algorithm("x25519mlkem768")
	assert.True(t, ok)
	assert.Equal(t, "X25519MLKEM768", got)
}

func TestUnknownNameIsNotGuessed(t *testing.T) {
	cases := []struct {
		kind string
		f    func(string) (string, bool)
		in   string
	}{
		{"algorithm", Algorithm, "rsa2048"},
		{"algorithm", Algorithm, "ECC"},
		{"algorithm", Algorithm, "RSA-PSS"},
		{"algorithm", Algorithm, ""},
		{"algorithm", Algorithm, "a.py//make//algorithm"},
		{"curve", Curve, "P-255"},
		{"curve", Curve, "prime256v2"},
		{"curve", Curve, "a.go//gen//bits"},
		{"curve", Curve, "crypto//elliptic//P257"},
		{"curve", Curve, "mymodule.SECP256R1"},
		{"curve", Curve, "Ed25519"},
		{"curve", Curve, "nistp257"},
		{"hash", Hash, "sha"},
		{"hash", Hash, "sha2"},
		{"hash", Hash, "sha3"},
		{"hash", Hash, "sha257"},
		{"hash", Hash, "mylib.sha256"},
		{"hash", Hash, "crypto//sha256//Sum"},
		{"mode", Mode, "gcm2"},
		{"mode", Mode, "mylib.MODE_ECB"},
		{"padding", Padding, "pkcs"},
	}
	for _, c := range cases {
		got, ok := c.f(c.in)
		assert.False(t, ok, "%s %q gives %q", c.kind, c.in, got)
		assert.Empty(t, got, "%s %q", c.kind, c.in)
	}
}

func TestKeyBits(t *testing.T) {
	cases := map[string]int{
		"2048":       2048,
		"1024":       1024,
		"256":        256,
		"P-256":      0,
		"X25519":     0,
		"ML-KEM-768": 0,
		"":           0,
		"-1":         0,
		"0x800":      0,
		"2048.0":     0,
	}
	for in, want := range cases {
		assert.Equal(t, want, KeyBits(in), in)
	}
}

func TestIsCurve(t *testing.T) {
	for _, c := range []string{"P-256", "P-384", "P-521", "secp256k1", "brainpoolP256r1", "Curve25519"} {
		assert.True(t, IsCurve(c), c)
	}
	for _, c := range []string{"2048", "", "ML-KEM-768", "prime256v1", "X25519"} {
		assert.False(t, IsCurve(c), c)
	}
}

func TestOwnCurve(t *testing.T) {
	for _, a := range []string{"X25519", "X448", "Ed25519", "Ed448"} {
		assert.Equal(t, a, OwnCurve(a), a)
	}
	for _, a := range []string{"ECDSA", "ECDH", "RSA", "X25519MLKEM768"} {
		assert.Empty(t, OwnCurve(a), a)
	}
}

func TestKnownNamesAreCanonical(t *testing.T) {
	known := Known()
	assert.NotEmpty(t, known)
	seen := map[string]bool{}
	for _, a := range known {
		assert.False(t, seen[a], "%s is listed two times", a)
		seen[a] = true
		got, ok := Algorithm(a)
		assert.True(t, ok, a)
		assert.Equal(t, a, got, "the canonical name %s must map to itself", a)
	}
	for _, h := range Hashes() {
		assert.True(t, seen[h], "the hash %s is not an algorithm", h)
	}
	for _, s := range []string{"MD5", "SHA-1", "RSA", "AES", "X25519MLKEM768", "MD2", "MD4", "RIPEMD-160", "RC2"} {
		assert.True(t, seen[s], s)
	}
}

func TestCanonicalNamesMapToThemselves(t *testing.T) {
	for _, list := range []struct {
		names []string
		f     func(string) (string, bool)
	}{
		{Curves(), Curve}, {Hashes(), Hash}, {Modes(), Mode}, {Paddings(), Padding},
	} {
		for _, n := range list.names {
			got, ok := list.f(n)
			assert.True(t, ok, n)
			assert.Equal(t, n, got, n)
		}
	}
}

func TestIsOperation(t *testing.T) {
	for _, op := range Operations() {
		assert.True(t, IsOperation(op), op)
	}
	for _, op := range []string{"", "sign-verify", "Sign", "digest"} {
		assert.False(t, IsOperation(op), op)
	}
}

func TestKeyAgreementOfCurve(t *testing.T) {
	cases := map[string]string{
		"Curve25519": "X25519",
		"Curve448":   "X448",
		"P-256":      "",
		"P-384":      "",
		"X25519":     "",
		"":           "",
	}
	for curve, want := range cases {
		assert.Equal(t, want, KeyAgreementOfCurve(curve), curve)
	}
}

func TestOldAlgorithmSpellings(t *testing.T) {
	for in, want := range map[string]string{"ARC2": "RC2", "rc2": "RC2", "RIPEMD160": "RIPEMD-160", "md4": "MD4", "md2": "MD2"} {
		got, ok := Algorithm(in)
		assert.True(t, ok, in)
		assert.Equal(t, want, got, in)
	}
	a, _, mode, _ := ParseJCATransformation("RC2/CBC/PKCS5Padding")
	assert.Equal(t, "RC2", a)
	assert.Equal(t, "CBC", mode)
}
