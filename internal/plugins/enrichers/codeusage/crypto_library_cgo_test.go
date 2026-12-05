//go:build cgo

package codeusage

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/report"
)

func TestLibraryOfAnAsset(t *testing.T) {
	cryptography := &model.Package{ID: model.MustPackageVersion(model.EcosystemPyPI, "cryptography", "43.0.1")}
	pycryptodome := &model.Package{ID: model.MustPackageVersion(model.EcosystemPyPI, "pycryptodome", "3.20.0")}
	unpinned := &model.Package{ID: model.MustPackageVersion(model.EcosystemPyPI, "cryptography", "")}
	xcrypto := &model.Package{ID: model.MustPackageVersion(model.EcosystemGo, "golang.org/x/crypto", "v0.31.0")}
	rsaKey := "from cryptography.hazmat.primitives.asymmetric import rsa\n\nrsa.generate_private_key(65537, 2048)\n"
	cases := []struct {
		name  string
		file  string
		code  string
		pkgs  []*model.Package
		label string
		want  string
	}{
		{"python stdlib", "a.py", "import hashlib\n\nhashlib.md5(b'x')\n", nil, "MD5", "stdlib"},
		{"go stdlib", "a.go", "package a\n\nimport \"crypto/md5\"\n\nfunc F(b []byte) { md5.Sum(b) }\n", nil, "MD5", "stdlib"},
		{"java stdlib", "A.java", "import java.security.MessageDigest;\nclass A {\n  void f() throws Exception {\n    MessageDigest.getInstance(\"MD5\");\n  }\n}\n", nil, "MD5", "stdlib"},
		{"node stdlib", "a.js", "const crypto = require('crypto');\ncrypto.createHash('md5');\n", nil, "MD5", "stdlib"},
		{"node: stdlib", "a.js", "const crypto = require('node:crypto');\ncrypto.createHash('md5');\n", nil, "MD5", "stdlib"},
		{"a package with a version", "a.py", rsaKey, []*model.Package{cryptography}, "RSA-2048", "cryptography 43.0.1"},
		{"a go module with a version", "a.go", "package a\n\nimport \"golang.org/x/crypto/chacha20poly1305\"\n\nfunc F(k []byte) { chacha20poly1305.New(k) }\n", []*model.Package{xcrypto}, "ChaCha20-Poly1305", "golang.org/x/crypto v0.31.0"},
		{"a package with no version", "a.py", rsaKey, []*model.Package{unpinned}, "RSA-2048", "cryptography"},
		{"a package with no version and stdlib", "a.py", "import hashlib\nfrom cryptography.hazmat.primitives import hashes\n\nhashlib.md5(b'x')\nhashes.MD5()\n", []*model.Package{unpinned}, "MD5", "cryptography, stdlib"},
		{"an unknown module", "a.py", rsaKey, nil, "RSA-2048", "cryptography.hazmat.primitives.asymmetric"},
		{"two libraries", "a.py", "import hashlib\nfrom Crypto.Hash import MD5\n\nhashlib.md5(b'x')\nMD5.new(b'x')\n", []*model.Package{pycryptodome}, "MD5", "pycryptodome 3.20.0, stdlib"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, tc.file, tc.code)
			e := NewWith(dir, Options{}, newAnalyzer(Options{}))
			require.NoError(t, e.Enrich(context.Background(), tc.pkgs))
			caps, err := e.Capabilities(context.Background(), tc.pkgs)
			require.NoError(t, err)
			got := librariesOf(caps)
			assert.Equal(t, tc.want, got[tc.label], "%v", got)
		})
	}
}

// TestLibraryOfAnAssetInAContinuedScan runs Capabilities with no Enrich, as
// a continued scan does when an earlier run enriched each package.
func TestLibraryOfAnAssetInAContinuedScan(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.py", "from cryptography.hazmat.primitives.asymmetric import rsa\n\nrsa.generate_private_key(65537, 2048)\n")
	e := NewWith(dir, Options{}, newAnalyzer(Options{}))
	cryptography := &model.Package{ID: model.MustPackageVersion(model.EcosystemPyPI, "cryptography", "43.0.1")}
	caps, err := e.Capabilities(context.Background(), []*model.Package{cryptography})
	require.NoError(t, err)
	assert.Equal(t, "cryptography 43.0.1", librariesOf(caps)["RSA-2048"])
}

// librariesOf returns the library of each crypto asset, by label.
func librariesOf(caps []report.Capability) map[string]string {
	out := map[string]string{}
	for _, c := range caps {
		for _, a := range c.CryptoAssets {
			out[a.Label()] = a.Library
		}
	}
	return out
}
