// Package names holds the canonical names of crypto algorithms, curves,
// hashes, modes and paddings, and the parsers of the names that a call
// gives in a string. Each lookup takes a library spelling or a call graph
// namespace, as crypto//elliptic//P256. A spelling that is not in a table
// is unknown. A lookup never picks a near name.
package names

import (
	"slices"
	"strings"
)

// table maps spellings to one canonical name.
type table struct {
	// plain maps a normalized spelling to its canonical name.
	plain map[string]string
	// qualified maps a dotted name, as crypto.sha256.New, to its canonical
	// name. The match is exact.
	qualified map[string]string
	// modules are the modules whose members are plain spellings, as
	// hashlib for hashlib.sha256.
	modules map[string]bool
	// canonical lists the canonical names in their order of declaration.
	canonical []string
}

func newTable(spellings [][]string, qualified map[string]string, modules ...string) table {
	t := table{plain: map[string]string{}, qualified: qualified, modules: map[string]bool{}}
	for _, row := range spellings {
		t.canonical = append(t.canonical, row[0])
		for _, s := range row {
			t.plain[normalize(s)] = row[0]
		}
	}
	for _, m := range modules {
		t.modules[m] = true
	}
	return t
}

func (t table) lookup(s string) (string, bool) {
	s = strings.TrimSuffix(strings.TrimSpace(s), "()")
	s = strings.ReplaceAll(s, "//", ".")
	if s == "" {
		return "", false
	}
	if v, ok := t.qualified[s]; ok {
		return v, true
	}
	if i := strings.LastIndex(s, "."); i >= 0 {
		if !t.modules[s[:i]] {
			return "", false
		}
		s = s[i+1:]
	}
	v, ok := t.plain[normalize(s)]
	return v, ok
}

// normalize folds the case and drops the separators that libraries
// spell in different ways: SHA-512/256, sha512_256 and SHA512/256 are one
// name.
func normalize(s string) string {
	return strings.NewReplacer("-", "", "_", "", " ", "", "/", "").Replace(strings.ToLower(s))
}

var algorithmSpellings = [][]string{
	{"RSA"},
	{"DSA"},
	{"DH", "DiffieHellman", "FFDH"},
	{"ECDSA"},
	{"ECDH"},
	// EC is an elliptic curve key that serves ECDSA or ECDH, as the key of
	// JCA KeyPairGenerator "EC" or of pyca ec.generate_private_key.
	{"EC"},
	{"EdDSA"},
	{"Ed25519"},
	{"Ed448"},
	{"X25519"},
	{"X448"},
	{"X25519MLKEM768"},
	{"ML-KEM"},
	{"ML-DSA"},
	{"SLH-DSA"},
	{"LMS"},
	{"XMSS"},
	{"AES"},
	{"DES"},
	{"3DES", "DESede", "TripleDES", "TDEA", "DES3"},
	{"RC4", "ARC4", "ARCFOUR"},
	{"Blowfish"},
	{"RC2", "ARC2"},
	{"ChaCha20"},
	{"ChaCha20-Poly1305"},
	{"XChaCha20-Poly1305"},
	{"HMAC"},
	{"CMAC"},
	{"Poly1305"},
	{"PBKDF2"},
	{"HKDF"},
	{"scrypt"},
	{"bcrypt"},
	{"Argon2", "Argon2id", "Argon2i", "Argon2d"},
}

var algorithms = newTable(append(algorithmSpellings, hashSpellings...), hashQualified, hashModules...)

// Algorithm returns the canonical name of an algorithm. A hash is also an
// algorithm.
func Algorithm(s string) (string, bool) { return algorithms.lookup(s) }

// Known returns every canonical algorithm name.
func Known() []string { return append([]string(nil), algorithms.canonical...) }

var modeSpellings = [][]string{
	{"ECB"},
	{"CBC"},
	{"CFB"},
	{"CFB1"},
	{"CFB8"},
	{"OFB"},
	{"CTR"},
	{"GCM"},
	{"CCM"},
	{"OCB"},
	{"XTS"},
	{"EAX"},
	{"SIV"},
	{"GCM-SIV"},
}

// modes reads the mode names of pyca and PyCryptodome, as modes.GCM and
// AES.MODE_GCM. PyCryptodome installs as Crypto, and pycryptodomex as
// Cryptodome.
var modes = newTable(withModePrefix(modeSpellings), nil,
	"modes", "cryptography.hazmat.primitives.ciphers.modes",
	"AES", "DES", "DES3", "Blowfish", "ARC2",
	"Crypto.Cipher.AES", "Crypto.Cipher.DES", "Crypto.Cipher.DES3", "Crypto.Cipher.Blowfish", "Crypto.Cipher.ARC2",
	"Cryptodome.Cipher.AES", "Cryptodome.Cipher.DES", "Cryptodome.Cipher.DES3", "Cryptodome.Cipher.Blowfish", "Cryptodome.Cipher.ARC2",
)

// withModePrefix adds the PyCryptodome spelling MODE_X of each mode.
func withModePrefix(rows [][]string) [][]string {
	out := make([][]string, 0, len(rows))
	for _, row := range rows {
		r := append([]string(nil), row...)
		for _, s := range row {
			r = append(r, "MODE_"+s)
		}
		out = append(out, r)
	}
	return out
}

// Mode returns the canonical name of a block cipher mode.
func Mode(s string) (string, bool) { return modes.lookup(s) }

// Modes returns every canonical mode name.
func Modes() []string { return append([]string(nil), modes.canonical...) }

var paddings = newTable([][]string{
	{"PKCS1v15", "PKCS1", "PKCS1Padding"},
	{"OAEP", "OAEPPadding"},
	{"PSS"},
	{"PKCS5", "PKCS5Padding"},
	{"PKCS7", "PKCS7Padding"},
	{"ISO10126", "ISO10126Padding"},
	{"None", "NoPadding"},
}, nil,
	"padding", "cryptography.hazmat.primitives.asymmetric.padding", "cryptography.hazmat.primitives.padding",
)

// oaepPrefix starts the JCA names of OAEP with a digest, as
// OAEPWithSHA-256AndMGF1Padding.
const oaepPrefix = "oaepwith"

// Padding returns the canonical name of a padding scheme.
func Padding(s string) (string, bool) {
	if strings.HasPrefix(normalize(s), oaepPrefix) {
		return "OAEP", true
	}
	return paddings.lookup(s)
}

// Paddings returns every canonical padding name.
func Paddings() []string { return append([]string(nil), paddings.canonical...) }

var operations = []string{"keygen", "sign", "verify", "encrypt", "decrypt", "key-agree", "hash", "mac", "kdf"}

// Operations returns every crypto operation that a crypto asset can name.
func Operations() []string { return append([]string(nil), operations...) }

// IsOperation reports whether s is a crypto operation.
func IsOperation(s string) bool { return slices.Contains(operations, s) }
