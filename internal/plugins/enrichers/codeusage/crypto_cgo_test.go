//go:build cgo

package codeusage

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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

// fixtureAssets runs the embedded signatures on a fixture and returns the
// facts of the crypto assets by line, in the form of a want line.
func fixtureAssets(t *testing.T, path string) map[int][]wantAsset {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	root := t.TempDir()
	write(t, root, filepath.Base(path), string(data))
	a, err := newAnalyzer(Options{})(context.Background(), root)
	require.NoError(t, err)
	blocks, err := signatureBlocks()
	require.NoError(t, err)
	out := map[int][]wantAsset{}
	for _, c := range group(a.Matches, blocks) {
		for _, as := range c.CryptoAssets {
			for _, o := range as.Occurrences {
				out[o.Line] = append(out[o.Line], wantOf(o.Line, as))
			}
		}
	}
	return out
}

func wantOf(line int, a report.CryptoAsset) wantAsset {
	p := a.Parameter
	if p == "" {
		p = "?"
	}
	return wantAsset{line: line, algorithm: a.Algorithm, parameter: p, operation: a.Operation, root: a.Root}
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
				assert.Contains(t, got[w.line], w, "%s:%d: want %s, got %v", path, w.line, w, got[w.line])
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

// TestCapabilitiesOfTheFixturesAreUnchanged pins the capabilities of the
// crypto fixtures, with no crypto asset, to a golden file. The golden file
// holds the output of origin/v2 at c005ff7e, so a crypto block that changes
// a field of a capability of today fails here.
func TestCapabilitiesOfTheFixturesAreUnchanged(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "crypto", "*"))
	require.NoError(t, err)
	blocks, err := signatureBlocks()
	require.NoError(t, err)
	got := map[string][]report.Capability{}
	for _, path := range files {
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
