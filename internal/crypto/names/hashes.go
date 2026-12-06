package names

import "strings"

var hashSpellings = [][]string{
	{"MD2"},
	{"MD4"},
	{"MD5"},
	{"SHA-1", "SHA1"},
	{"SHA-224"},
	{"SHA-256"},
	{"SHA-384"},
	{"SHA-512"},
	{"SHA-512/224"},
	{"SHA-512/256"},
	{"SHA3-224"},
	{"SHA3-256"},
	{"SHA3-384"},
	{"SHA3-512"},
	{"SHAKE128"},
	{"SHAKE256"},
	// BLAKE2b512 and BLAKE2s256 are the OpenSSL names, as Node reads them.
	{"BLAKE2b", "BLAKE2b512", "BLAKE2B-512"},
	{"BLAKE2s", "BLAKE2s256", "BLAKE2S-256"},
	{"BLAKE3"},
	{"RIPEMD-160", "RIPEMD160", "RMD160"},
}

// hashModules hold the hash names of hashlib, pyca, PyCryptodome and the
// crypto.Hash constants of Go, as hashlib.sha256 and crypto.SHA256.
var hashModules = append([]string{
	"hashlib",
	"hashes",
	"cryptography.hazmat.primitives.hashes",
	"Crypto.Hash",
	"Cryptodome.Hash",
	"crypto",
}, nobleHashModules()...)

// nobleHashModules are the modules of @noble/hashes that export a hash
// function, as sha256 of @noble/hashes/sha256. Version 2 imports them with
// the .js suffix.
func nobleHashModules() []string {
	var out []string
	for _, m := range []string{"sha1", "sha2", "sha256", "sha512", "sha3", "legacy", "blake2b", "blake2s", "blake3"} {
		out = append(out, "@noble.hashes."+m, "@noble.hashes."+m+".js")
	}
	return out
}

// goHashFuncs are the constructors of the Go hash packages, by package.
var goHashFuncs = map[string]map[string]string{
	"md5":    {"New": "MD5"},
	"sha1":   {"New": "SHA-1"},
	"sha256": {"New": "SHA-256", "New224": "SHA-224"},
	"sha512": {"New": "SHA-512", "New384": "SHA-384", "New512_224": "SHA-512/224", "New512_256": "SHA-512/256"},
	"sha3":   {"New224": "SHA3-224", "New256": "SHA3-256", "New384": "SHA3-384", "New512": "SHA3-512"},
}

// goHashPaths are the import paths of each Go hash package.
var goHashPaths = map[string][]string{
	"md5":    {"crypto/md5"},
	"sha1":   {"crypto/sha1"},
	"sha256": {"crypto/sha256"},
	"sha512": {"crypto/sha512"},
	"sha3":   {"crypto/sha3", "golang.org/x/crypto/sha3"},
}

// hashQualified maps the constructor of a Go hash, as crypto.sha256.New
// or sha256.New, to its hash.
var hashQualified = func() map[string]string {
	out := map[string]string{}
	for pkg, funcs := range goHashFuncs {
		for fn, h := range funcs {
			out[pkg+"."+fn] = h
			for _, p := range goHashPaths[pkg] {
				out[strings.ReplaceAll(p, "/", ".")+"."+fn] = h
			}
		}
	}
	return out
}()

var hashes = newTable(hashSpellings, hashQualified, hashModules...)

// Hash returns the canonical name of a hash function.
func Hash(s string) (string, bool) { return hashes.lookup(s) }

// Hashes returns every canonical hash name.
func Hashes() []string { return append([]string(nil), hashes.canonical...) }
