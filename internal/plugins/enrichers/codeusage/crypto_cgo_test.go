//go:build cgo

package codeusage

import (
	"bufio"
	"cmp"
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/crypto/rules"
	"github.com/safedep/vet/v2/internal/golden"
	"github.com/safedep/vet/v2/report"
)

// TestCryptoSignatures runs the crypto signatures on one program for each
// language. Each program calls the APIs the way their documentation does.
// The matched algorithms must be exactly the expected ones.
func TestCryptoSignatures(t *testing.T) {
	cases := map[string][]string{
		"crypto.py": {
			"md5", "sha1", "sha256", "sha512", "sha3", "blake2", "hmac", "scrypt", "aes", "chacha20poly1305", "des",
			"rc4", "rsa", "ecdsa", "ed25519", "ecdh", "pbkdf2", "hkdf", "bcrypt", "argon2", "random", "tls", "x509", "jwt",
		},
		"crypto.js": {
			"md5", "sha1", "sha256", "sha512", "sha3", "hmac", "aes", "3des", "rc4", "rsa", "ecdsa", "ed25519",
			"ecdh", "pbkdf2", "scrypt", "hkdf", "bcrypt", "random", "tls", "x509", "jwt",
		},
		"Crypto.java": {
			"md5", "sha1", "sha256", "sha512", "hmac", "aes", "3des", "des", "rsa", "ecdsa", "ed25519",
			"ecdh", "pbkdf2", "bcrypt", "random", "tls", "x509", "jwt",
		},
		"crypto.go": {
			"md5", "sha1", "sha256", "sha512", "sha3", "hmac", "aes", "3des", "des", "rc4", "chacha20poly1305", "rsa",
			"ecdsa", "ed25519", "ecdh", "pbkdf2", "bcrypt", "scrypt", "argon2", "hkdf", "random", "tls", "ssh", "x509", "jwt",
		},
		"Crypto.cs": {
			"md5", "sha1", "sha256", "sha512", "hmac", "aes", "3des", "rsa", "ecdsa", "ecdh", "pbkdf2", "hkdf",
			"random", "x509", "tls", "jwt", "bcrypt",
		},
		"crypto.rs": {
			"md5", "sha1", "sha256", "sha512", "sha3", "blake3", "hmac", "aes", "chacha20poly1305", "rsa", "ed25519",
			"ecdh", "pbkdf2", "bcrypt", "argon2", "hkdf", "tls", "x509", "jwt", "random",
		},
		"crypto.php": {
			"md5", "sha1", "sha256", "sha512", "sha3", "hmac", "aes", "3des", "chacha20poly1305", "rsa", "ed25519",
			"pbkdf2", "bcrypt", "argon2", "hkdf", "random", "x509", "ssh", "jwt",
		},
		"crypto.rb": {
			"md5", "sha1", "sha256", "sha512", "hmac", "aes", "3des", "rsa", "ecdsa", "pbkdf2", "scrypt", "hkdf",
			"bcrypt", "random", "tls", "x509", "jwt",
		},
	}
	for file, algorithms := range cases {
		t.Run(file, func(t *testing.T) {
			var got []string
			for _, id := range fixtureMatches(t, "crypto", file, "cryptography") {
				got = append(got, strings.TrimPrefix(id, "crypto."))
			}
			assert.Empty(t, missing(algorithms, got), "algorithms that do not match")
			assert.Empty(t, missing(got, algorithms), "algorithms that match and should not")
		})
	}
}

// fixtureMatches runs the embedded signatures on testdata/<dir>/<file> and
// returns the ids of the matched signatures that have the tag, each once.
func fixtureMatches(t *testing.T, dir, file, tag string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", dir, file))
	require.NoError(t, err)
	root := t.TempDir()
	write(t, root, file, string(data))

	a, err := newAnalyzer(Options{})(context.Background(), root)
	require.NoError(t, err)
	var ids []string
	for _, m := range a.Matches {
		if slices.Contains(m.Signature.Tags, tag) && !slices.Contains(ids, m.Signature.ID) {
			ids = append(ids, m.Signature.ID)
		}
	}
	slices.Sort(ids)
	return ids
}

// missing returns the items of want that got does not have.
func missing(want, got []string) []string {
	var out []string
	for _, w := range want {
		if !slices.Contains(got, w) {
			out = append(out, w)
		}
	}
	return out
}

// wantLine is a comment of a crypto fixture that states the asset of the
// call on its line: "want: <algorithm> <parameter or ?> <operation>", with
// the word root at the end for a root key.
var wantLine = regexp.MustCompile(`want: (\S+) (\S+) (\S+)(?: (root))?\s*$`)

type wantAsset struct {
	line                            int
	algorithm, parameter, operation string
	root                            bool
}

func (w wantAsset) String() string {
	s := w.algorithm + " " + w.parameter + " " + w.operation
	if w.root {
		s += " root"
	}
	return s
}

// parseWant reads the want comment of a line. A line with "want:" that
// does not have the form of a want line is an error, so a typo does not
// skip a check.
func parseWant(n int, text string) (wantAsset, bool, error) {
	if !strings.Contains(text, "want:") {
		return wantAsset{}, false, nil
	}
	m := wantLine.FindStringSubmatch(text)
	if m == nil {
		return wantAsset{}, true, fmt.Errorf("line %d: %q is not want: <algorithm> <parameter or ?> <operation> [root]", n, text)
	}
	return wantAsset{line: n, algorithm: m[1], parameter: m[2], operation: m[3], root: m[4] != ""}, true, nil
}

// wantLines reads the want lines of a fixture.
func wantLines(t *testing.T, path string) []wantAsset {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	var out []wantAsset
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		w, found, err := parseWant(n, sc.Text())
		assert.NoError(t, err, path)
		if found && err == nil {
			out = append(out, w)
		}
	}
	require.NoError(t, sc.Err())
	return out
}

// fixtureAsset is the asset of a call of a fixture, in the form of a want
// line, with the signature that gives it.
type fixtureAsset struct {
	signature string
	want      wantAsset
}

// fixtureAssets runs the embedded signatures on a fixture and returns the
// crypto assets by line.
func fixtureAssets(t *testing.T, path string) map[int][]fixtureAsset {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	root := t.TempDir()
	write(t, root, filepath.Base(path), string(data))
	a, err := newAnalyzer(Options{})(context.Background(), root)
	require.NoError(t, err)
	blocks, err := signatureBlocks()
	require.NoError(t, err)
	out := map[int][]fixtureAsset{}
	for id, c := range group(a.Matches, blocks) {
		for _, as := range c.CryptoAssets {
			for _, o := range as.Occurrences {
				out[o.Line] = append(out[o.Line], fixtureAsset{signature: id, want: wantOf(o.Line, as)})
			}
		}
	}
	return out
}

// wantOf writes an asset as a want line. An unknown value is "?".
func wantOf(line int, a report.CryptoAsset) wantAsset {
	or := func(s string) string { return cmp.Or(s, "?") }
	return wantAsset{line: line, algorithm: or(a.Algorithm), parameter: or(a.Parameter), operation: or(a.Operation), root: a.Root}
}

func wantsOf(as []fixtureAsset) []wantAsset {
	var out []wantAsset
	for _, a := range as {
		out = append(out, a.want)
	}
	return out
}

// TestCryptoWantLines compares each want line of the crypto fixtures with
// the asset that vet builds for the call on that line.
func TestCryptoWantLines(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "crypto", "*"))
	require.NoError(t, err)
	require.NotEmpty(t, files)
	for _, path := range files {
		wants := wantLines(t, path)
		if len(wants) == 0 {
			continue
		}
		t.Run(filepath.Base(path), func(t *testing.T) {
			got := fixtureAssets(t, path)
			for _, w := range wants {
				assert.Contains(t, wantsOf(got[w.line]), w, "%s:%d: want %s, got %v", path, w.line, w, wantsOf(got[w.line]))
			}
		})
	}
}

func TestWantLineSyntax(t *testing.T) {
	cases := map[string]string{
		"rsa.generate_private_key(65537, 2048)  # want: RSA 2048 keygen": "RSA 2048 keygen",
		"rsa.GenerateKey(rand.Reader, bits) // want: RSA ? keygen":       "RSA ? keygen",
		"x509 // want: RSA 2048 keygen root":                             "RSA 2048 keygen root",
		"hashlib.md5(x)  # want: MD5":                                    "error",
		"hashlib.md5(x)  # want: MD5 ? hash extra":                       "error",
		"hashlib.md5(x)": "",
	}
	for line, want := range cases {
		w, found, err := parseWant(7, line)
		switch want {
		case "":
			assert.False(t, found, line)
		case "error":
			assert.True(t, found, line)
			assert.Error(t, err, line)
		default:
			require.NoError(t, err, line)
			assert.Equal(t, want, w.String(), line)
			assert.Equal(t, 7, w.line)
		}
	}
}

// v2Fixtures are the crypto fixtures of origin/v2. A new call form goes in
// another file, as assets.py, so the golden file keeps the v2 output. A
// want comment on a line of these files does not change a match.
var v2Fixtures = []string{"Crypto.cs", "Crypto.java", "crypto.go", "crypto.js", "crypto.php", "crypto.py", "crypto.rb", "crypto.rs"}

// fixtureLanguages are the languages of phase 1, by the extension of a
// fixture.
var fixtureLanguages = map[string]string{".py": "python", ".go": "go", ".js": "javascript", ".java": "java"}

// TestEachCryptoSignatureLanguageHasAWantLine checks that each signature
// with a crypto block has a want line in each language of phase 1 that it
// has, so make check names a call form with no fixture.
func TestEachCryptoSignatureLanguageHasAWantLine(t *testing.T) {
	set, err := loadSignatures()
	require.NoError(t, err)
	withBlock := map[string]bool{}
	for k := range set.blocks {
		withBlock[k.id] = true
	}
	require.NotEmpty(t, withBlock)
	files, err := filepath.Glob(filepath.Join("testdata", "crypto", "*"))
	require.NoError(t, err)
	covered := map[string]map[string]bool{}
	for _, path := range files {
		lang := fixtureLanguages[filepath.Ext(path)]
		if lang == "" {
			continue
		}
		wants := wantLines(t, path)
		if len(wants) == 0 {
			continue
		}
		got := fixtureAssets(t, path)
		for _, w := range wants {
			for _, a := range got[w.line] {
				if a.want == w {
					if covered[a.signature] == nil {
						covered[a.signature] = map[string]bool{}
					}
					covered[a.signature][lang] = true
				}
			}
		}
	}
	for _, s := range set.signatures {
		if !withBlock[s.GetId()] {
			continue
		}
		for lang := range s.GetLanguages() {
			if slices.Contains(slices.Collect(maps.Values(fixtureLanguages)), lang) {
				assert.True(t, covered[s.GetId()][lang], "signature %s has a crypto block and no want line in a %s fixture", s.GetId(), lang)
			}
		}
	}
}

// TestCapabilitiesOfTheFixturesAreUnchanged pins the capabilities of the
// crypto fixtures, with no crypto asset, to a golden file. The golden file
// holds the output of origin/v2 at c005ff7e, so a crypto block that changes
// a field of a capability of today fails here.
func TestCapabilitiesOfTheFixturesAreUnchanged(t *testing.T) {
	blocks, err := signatureBlocks()
	require.NoError(t, err)
	got := map[string][]report.Capability{}
	for _, name := range v2Fixtures {
		path := filepath.Join("testdata", "crypto", name)
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		root := t.TempDir()
		write(t, root, filepath.Base(path), string(data))
		a, err := newAnalyzer(Options{})(context.Background(), root)
		require.NoError(t, err)
		caps := sortedCapabilities(group(a.Matches, blocks))
		for i := range caps {
			caps[i].CryptoAssets = nil
		}
		got[filepath.Base(path)] = caps
	}
	golden.AssertJSON(t, filepath.Join("testdata", "crypto-capabilities.golden.json"), got)
}

// rulelessAlgorithms are the algorithms of a crypto block that no row of
// nist-ir-8547 judges. NIST approves none of them, so the profile gives
// them the status unknown (review A decision).
var rulelessAlgorithms = map[string]bool{"ChaCha20": true, "ChaCha20-Poly1305": true, "BLAKE2b": true, "BLAKE2s": true, "BLAKE3": true}

// typicalUses gives the hash or the parameter that an algorithm needs for
// a rule to match.
var typicalUses = map[string]rules.Use{
	"HMAC":  {Algorithm: "HMAC", Hash: "SHA-256"},
	"RSA":   {Algorithm: "RSA", Parameter: "2048"},
	"ECDSA": {Algorithm: "ECDSA", Parameter: "P-256"},
	"ECDH":  {Algorithm: "ECDH", Parameter: "P-256"},
	"DH":    {Algorithm: "DH", Parameter: "2048"},
}

func TestEachCryptoAlgorithmHasARule(t *testing.T) {
	set, err := loadSignatures()
	require.NoError(t, err)
	p, err := rules.ProfileNamed("nist-ir-8547")
	require.NoError(t, err)
	algorithms := map[string]bool{}
	for _, b := range set.blocks {
		if b.Algorithm != "" && b.Algorithm != unknownAlgorithm {
			algorithms[b.Algorithm] = true
		}
	}
	require.NotEmpty(t, algorithms)
	for a := range algorithms {
		u, ok := typicalUses[a]
		if !ok {
			u = rules.Use{Algorithm: a}
		}
		status := p.Judge(u).Status
		if rulelessAlgorithms[a] {
			assert.Equal(t, rules.Unknown, status, "%s now has a rule: remove it from rulelessAlgorithms", a)
			continue
		}
		assert.NotEqual(t, rules.Unknown, status, "the algorithm %s of a crypto block has no row in nist-ir-8547", a)
	}
}

// TestWeakTagAgreesWithTheRules keeps the weak tag of the signatures equal
// to the rules: the signature algorithms of the signatures with the tag
// are the block algorithms that nist-ir-8547 judges broken or not approved
// with no parameter. A default scan keeps the tag, because it has no
// profile (review decision Q2).
func TestWeakTagAgreesWithTheRules(t *testing.T) {
	set, err := loadSignatures()
	require.NoError(t, err)
	p, err := rules.ProfileNamed("nist-ir-8547")
	require.NoError(t, err)
	tagged := map[string]bool{}
	for _, s := range set.signatures {
		if slices.Contains(s.GetTags(), report.TagWeak) {
			b, ok := set.blocks[blockKey{id: s.GetId(), condition: -1}]
			require.True(t, ok, "the weak signature %s has no signature block", s.GetId())
			tagged[b.Algorithm] = true
		}
	}
	judged := map[string]bool{}
	for _, b := range set.blocks {
		if b.Algorithm == "" || b.Algorithm == unknownAlgorithm {
			continue
		}
		if st := p.Judge(rules.Use{Algorithm: b.Algorithm}).Status; st == rules.Broken || st == rules.NotApproved {
			judged[b.Algorithm] = true
		}
	}
	assert.Equal(t, judged, tagged)
}

// TestEachAlgorithmHasOneSignature keeps each crypto asset in one
// capability: no two signatures name one algorithm at the signature level.
func TestEachAlgorithmHasOneSignature(t *testing.T) {
	set, err := loadSignatures()
	require.NoError(t, err)
	owner := map[string]string{}
	for k, b := range set.blocks {
		if k.condition != -1 || b.Algorithm == "" || b.Algorithm == unknownAlgorithm {
			continue
		}
		assert.NotContains(t, owner, b.Algorithm, "signatures %s and %s both name %s", owner[b.Algorithm], k.id, b.Algorithm)
		owner[b.Algorithm] = k.id
	}
	assert.Len(t, owner, 19)
}
