//go:build cgo

package codeusage

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const pyCA = `from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa


def make_ca():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return x509.BasicConstraints(ca=True, path_length=None), key


def make_leaf():
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    return x509.BasicConstraints(ca=False, path_length=None), key


def make_other():
    return rsa.generate_private_key(public_exponent=65537, key_size=4096)
`

const goCA = `package ca

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
)

func MakeCA(priv *rsa.PrivateKey, digest []byte) *x509.Certificate {
	rsa.GenerateKey(rand.Reader, 2048)
	rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest)
	return &x509.Certificate{IsCA: true, BasicConstraintsValid: true}
}

func MakeLeaf() *x509.Certificate {
	rsa.GenerateKey(rand.Reader, 3072)
	return &x509.Certificate{IsCA: false}
}

func MakeOther() {
	rsa.GenerateKey(rand.Reader, 4096)
}
`

// rootLabels scans one file and returns the root mark of each asset, by
// label.
func rootLabels(t *testing.T, name, code string) map[string]bool {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, name, code)
	caps, err := NewWith(dir, Options{}, newAnalyzer(Options{})).Capabilities(context.Background(), nil)
	require.NoError(t, err)
	out := map[string]bool{}
	for _, c := range caps {
		assert.NotEqual(t, "crypto.ca-marker", c.ID, "a CA marker is not a capability")
		for _, a := range c.CryptoAssets {
			out[a.Label()] = a.Root
		}
	}
	return out
}

func TestRootKeyInTheFunctionOfACACertificate(t *testing.T) {
	for name, code := range map[string]string{"ca.py": pyCA, "ca.go": goCA} {
		got := rootLabels(t, name, code)
		assert.True(t, got["RSA-2048"], "%s: the key of the CA function is a root key", name)
	}
}

func TestOnlyAKeygenIsARootKey(t *testing.T) {
	got := rootLabels(t, "ca.go", goCA)
	require.Contains(t, got, "RSA (size ?) with SHA-256")
	assert.False(t, got["RSA (size ?) with SHA-256"], "a sign call in the CA function is not a root key")
}

func TestKeyInAnotherFunctionIsNotARootKey(t *testing.T) {
	for name, code := range map[string]string{"ca.py": pyCA, "ca.go": goCA} {
		got := rootLabels(t, name, code)
		require.Contains(t, got, "RSA-3072", name)
		require.Contains(t, got, "RSA-4096", name)
		assert.False(t, got["RSA-3072"], "%s: a leaf certificate does not mark a root key", name)
		assert.False(t, got["RSA-4096"], "%s: a key in another function is not a root key", name)
	}
}

// pyScript makes its keys and certificates at the top level of the file,
// as community.crypto tests/create-certificates.py: a CA and a leaf.
const pyScript = `from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ca = x509.BasicConstraints(ca=True, path_length=None)
leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
leaf = x509.BasicConstraints(ca=False, path_length=None)
`

func TestKeyAtTheTopLevelIsNotARootKey(t *testing.T) {
	got := rootLabels(t, "create-certificates.py", pyScript)
	require.Contains(t, got, "RSA-2048")
	require.Contains(t, got, "RSA-3072")
	assert.False(t, got["RSA-2048"], "the top level of a file is no function")
	assert.False(t, got["RSA-3072"], "the leaf key of a script is not a root key")
}
