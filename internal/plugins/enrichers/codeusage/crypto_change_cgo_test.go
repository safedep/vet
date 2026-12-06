//go:build cgo

package codeusage

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/gitbase/gitbasetest"
	"github.com/safedep/vet/v2/model"
)

const md5Once = "import hashlib\n\n\ndef f(data):\n    return hashlib.md5(data)\n"

// occurrenceChanges scans dir and returns the change of each crypto
// occurrence by asset label, in line order.
func occurrenceChanges(t *testing.T, dir string, o Options) map[string][]model.Change {
	t.Helper()
	caps, err := NewWith(dir, o, newAnalyzer(o)).Capabilities(context.Background(), nil)
	require.NoError(t, err)
	out := map[string][]model.Change{}
	for _, c := range caps {
		for _, a := range c.CryptoAssets {
			for _, oc := range a.Occurrences {
				out[a.Label()] = append(out[a.Label()], oc.Change)
			}
		}
	}
	return out
}

func TestOccurrenceThatMovesIsUnchanged(t *testing.T) {
	dir := gitbasetest.Repo(t, map[string]string{"a.py": md5Once})
	gitbasetest.Write(t, dir, "a.py", "import hashlib\n\nX = 1\nY = 2\n\n\ndef f(data):\n    return hashlib.md5(data)\n")
	got := occurrenceChanges(t, dir, Options{BaseRef: "HEAD"})
	assert.Equal(t, map[string][]model.Change{"MD5": {model.ChangeUnchanged}}, got)
}

// The new call is above the old call, so the line text tells them apart.
func TestSecondCallOfOneAssetIsAdded(t *testing.T) {
	dir := gitbasetest.Repo(t, map[string]string{"a.py": md5Once})
	gitbasetest.Write(t, dir, "a.py", "import hashlib\n\n\ndef f(data):\n    hashlib.md5(data)\n    return hashlib.md5(data)\n")
	got := occurrenceChanges(t, dir, Options{BaseRef: "HEAD"})
	assert.Equal(t, map[string][]model.Change{"MD5": {model.ChangeAdded, model.ChangeUnchanged}}, got)
}

func TestSecondCallBelowTheOldCallIsAdded(t *testing.T) {
	dir := gitbasetest.Repo(t, map[string]string{"a.py": md5Once})
	gitbasetest.Write(t, dir, "a.py", "import hashlib\n\n\ndef f(data):\n    x = hashlib.md5(data)\n    return hashlib.md5(x)\n")
	got := occurrenceChanges(t, dir, Options{BaseRef: "HEAD"})
	assert.Equal(t, map[string][]model.Change{"MD5": {model.ChangeUnchanged, model.ChangeAdded}}, got, "with no equal line text, the calls match in line order")
}

func TestEditedCallIsUnchanged(t *testing.T) {
	dir := gitbasetest.Repo(t, map[string]string{"a.py": md5Once})
	gitbasetest.Write(t, dir, "a.py", "import hashlib\n\n\ndef f(data):\n    return hashlib.md5(data + b'salt')\n")
	got := occurrenceChanges(t, dir, Options{BaseRef: "HEAD"})
	assert.Equal(t, map[string][]model.Change{"MD5": {model.ChangeUnchanged}}, got)
}

func TestCallThatMovesToAnotherFunctionIsAdded(t *testing.T) {
	dir := gitbasetest.Repo(t, map[string]string{"a.py": md5Once})
	gitbasetest.Write(t, dir, "a.py", "import hashlib\n\n\ndef g(data):\n    return hashlib.md5(data)\n")
	got := occurrenceChanges(t, dir, Options{BaseRef: "HEAD"})
	assert.Equal(t, map[string][]model.Change{"MD5": {model.ChangeAdded}}, got)
}

func TestNewKeySizeIsAdded(t *testing.T) {
	key := func(bits string) string {
		return "from cryptography.hazmat.primitives.asymmetric import rsa\n\n\ndef f():\n    return rsa.generate_private_key(65537, " + bits + ")\n"
	}
	dir := gitbasetest.Repo(t, map[string]string{"a.py": key("2048")})
	gitbasetest.Write(t, dir, "a.py", key("1024"))
	got := occurrenceChanges(t, dir, Options{BaseRef: "HEAD"})
	assert.Equal(t, map[string][]model.Change{"RSA-1024": {model.ChangeAdded}}, got)
}

// A rename has no file in common with the base, so each occurrence of the
// renamed file is ADDED. vet does not follow renames.
func TestRenamedFileIsAddedAsAKnownLimit(t *testing.T) {
	dir := gitbasetest.Repo(t, map[string]string{"a.py": md5Once})
	require.NoError(t, os.Rename(filepath.Join(dir, "a.py"), filepath.Join(dir, "b.py")))
	got := occurrenceChanges(t, dir, Options{BaseRef: "HEAD"})
	assert.Equal(t, map[string][]model.Change{"MD5": {model.ChangeAdded}}, got)
}

func TestFullScanHasNoOccurrenceChange(t *testing.T) {
	dir := gitbasetest.Repo(t, map[string]string{"a.py": md5Once})
	got := occurrenceChanges(t, dir, Options{})
	assert.Equal(t, map[string][]model.Change{"MD5": {""}}, got)
}
