//go:build cgo

package codeusage

import (
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cryptoSig is a signature with a crypto block at the signature level and
// one at the level of its first python condition. A test replaces the
// marked lines.
const cryptoSig = `signatures:
  - id: crypto.rsa
    vendor: ""
    product: RSA
    tags: [cryptography]
    languages:
      python:
        match: any
        conditions:
          - type: call
            value: cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key
            crypto:
              operation: keygen
              key_size: {index: 1, keyword: key_size}
          - type: call
            value: cryptography.hazmat.primitives.asymmetric.rsa.*
      javascript:
        match: any
        conditions:
          - type: call
            value: crypto/generateKeyPairSync
            crypto:
              operation: keygen
              key_size: {index: 1, property: modulusLength}
    crypto:
      algorithm: RSA
`

func readCrypto(t *testing.T, yaml string) (*signatureSet, error) {
	t.Helper()
	return readSignatures(fstest.MapFS{"cryptography/asymmetric.yaml": {Data: []byte(yaml)}})
}

func TestCryptoBlockIsNotInTheProto(t *testing.T) {
	set, err := readCrypto(t, cryptoSig)
	require.NoError(t, err)
	require.Len(t, set.signatures, 1)
	assert.Equal(t, "crypto.rsa", set.signatures[0].GetId())
	assert.Len(t, set.signatures[0].GetLanguages()["python"].GetConditions(), 2)

	b, ok := set.blocks.effective("crypto.rsa", "python", 0)
	require.True(t, ok)
	assert.Equal(t, "RSA", b.Algorithm)
	assert.Equal(t, "keygen", b.Operation)
	require.NotNil(t, b.KeySize)
	require.NotNil(t, b.KeySize.Index)
	assert.Equal(t, 1, *b.KeySize.Index)
	assert.Equal(t, "key_size", b.KeySize.Keyword)

	b, ok = set.blocks.effective("crypto.rsa", "javascript", 0)
	require.True(t, ok)
	assert.Equal(t, "modulusLength", b.KeySize.Property)
}

func TestConditionBlockOverridesTheSignatureBlock(t *testing.T) {
	yaml := strings.Replace(cryptoSig, "            crypto:\n              operation: keygen\n              key_size: {index: 1, keyword: key_size}\n",
		"            crypto:\n              algorithm: DSA\n              operation: keygen\n", 1)
	set, err := readCrypto(t, yaml)
	require.NoError(t, err)

	b, ok := set.blocks.effective("crypto.rsa", "python", 0)
	require.True(t, ok)
	assert.Equal(t, "DSA", b.Algorithm, "the condition block wins")
	assert.Equal(t, "keygen", b.Operation)

	b, ok = set.blocks.effective("crypto.rsa", "python", 1)
	require.True(t, ok, "a condition with no block takes the signature block")
	assert.Equal(t, "RSA", b.Algorithm)
	assert.Empty(t, b.Operation)

	_, ok = set.blocks.effective("other.sig", "python", 0)
	assert.False(t, ok, "a signature with no block has no effective block")
}

func TestSignatureWithNoBlockHasNoBlock(t *testing.T) {
	yaml := strings.Replace(cryptoSig, "    crypto:\n      algorithm: RSA\n", "", 1)
	yaml = strings.ReplaceAll(yaml, "            crypto:\n              operation: keygen\n              key_size: {index: 1, keyword: key_size}\n", "")
	yaml = strings.ReplaceAll(yaml, "            crypto:\n              operation: keygen\n              key_size: {index: 1, property: modulusLength}\n", "")
	set, err := readCrypto(t, yaml)
	require.NoError(t, err)
	assert.Empty(t, set.blocks)
	_, ok := set.blocks.effective("crypto.rsa", "python", 1)
	assert.False(t, ok)
}

func TestCryptoBlockRejectsAnUnknownField(t *testing.T) {
	cases := map[string]string{
		"signature level": strings.Replace(cryptoSig, "      algorithm: RSA\n", "      algorithm: RSA\n      size: 2048\n", 1),
		"condition level": strings.Replace(cryptoSig, "              operation: keygen\n", "              operation: keygen\n              bits: 2\n", 1),
		"slot":            strings.Replace(cryptoSig, "{index: 1, keyword: key_size}", "{index: 1, name: key_size}", 1),
	}
	for name, yaml := range cases {
		_, err := readCrypto(t, yaml)
		assert.Error(t, err, name)
	}
}

func TestCryptoBlockRejectsAnUnknownName(t *testing.T) {
	cases := map[string]string{
		"algorithm":       strings.Replace(cryptoSig, "algorithm: RSA", "algorithm: rsa", 1),
		"near algorithm":  strings.Replace(cryptoSig, "algorithm: RSA", "algorithm: RSA2", 1),
		"operation":       strings.Replace(cryptoSig, "operation: keygen", "operation: generate", 1),
		"hash":            strings.Replace(cryptoSig, "algorithm: RSA\n", "algorithm: RSA\n      hash: sha256\n", 1),
		"mode":            strings.Replace(cryptoSig, "algorithm: RSA\n", "algorithm: RSA\n      mode: gcm\n", 1),
		"padding":         strings.Replace(cryptoSig, "algorithm: RSA\n", "algorithm: RSA\n      padding: oaep\n", 1),
		"curve":           strings.Replace(cryptoSig, "algorithm: RSA\n", "algorithm: RSA\n      curve: prime256v1\n", 1),
		"no algorithm":    strings.Replace(cryptoSig, "    crypto:\n      algorithm: RSA\n", "", 1),
		"empty slot":      strings.Replace(cryptoSig, "{index: 1, keyword: key_size}", "{}", 1),
		"property alone":  strings.Replace(cryptoSig, "{index: 1, keyword: key_size}", "{property: modulusLength}", 1),
		"negative index":  strings.Replace(cryptoSig, "{index: 1, keyword: key_size}", "{index: -1}", 1),
		"no value":        strings.Replace(cryptoSig, "algorithm: RSA\n", "algorithm: RSA\n      not_security: {slot: {keyword: usedforsecurity}}\n", 1),
		"block of a void": strings.Replace(cryptoSig, "      algorithm: RSA\n", "      algorithm: RSA\n      skip: true\n      operation: hash\n", 1),
	}
	for name, yaml := range cases {
		_, err := readCrypto(t, yaml)
		assert.Error(t, err, name)
	}
}

func TestCryptoBlockRejectsAnUnknownParser(t *testing.T) {
	yaml := strings.Replace(cryptoSig, "              key_size: {index: 1, keyword: key_size}\n",
		"              parse: {slot: {index: 0}, parser: jca}\n", 1)
	_, err := readCrypto(t, yaml)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "jca")

	for _, p := range cryptoParsers {
		ok := strings.Replace(cryptoSig, "              key_size: {index: 1, keyword: key_size}\n",
			"              parse: {slot: {index: 0}, parser: "+p+"}\n", 1)
		ok = strings.Replace(ok, "rsa.generate_private_key\n", "rsa.generate_private_key\n            args: [{index: 0, values: [\"65537\"]}]\n", 1)
		_, err := readCrypto(t, ok)
		assert.NoError(t, err, p)
	}
}

func TestCryptoBlockAcceptsEachField(t *testing.T) {
	yaml := strings.Replace(cryptoSig, "      algorithm: RSA\n", `      algorithm: RSA
      hash: SHA-256
      mode: GCM
      padding: OAEP
      curve: P-256
      curve_arg: {index: 0}
      hash_arg: {keyword: hash, property: name}
      not_security: {slot: {keyword: usedforsecurity}, value: "False"}
      ca: {slot: {field: IsCA}, value: "true"}
`, 1)
	set, err := readCrypto(t, yaml)
	require.NoError(t, err)
	b, ok := set.blocks.effective("crypto.rsa", "python", 1)
	require.True(t, ok)
	assert.Equal(t, "P-256", b.Curve)
	assert.Equal(t, "IsCA", b.CA.Slot.Field)
	assert.Equal(t, "False", b.NotSecurity.Value)
	require.NotNil(t, b.CurveArg.Index, "index 0 is a set index")
	assert.Equal(t, 0, *b.CurveArg.Index)
}

func TestBlockCanSayThatTheAlgorithmIsUnknown(t *testing.T) {
	yaml := strings.Replace(cryptoSig, "algorithm: RSA", "algorithm: unknown\n      mode_arg: {index: 1, keyword: mode}", 1)
	set, err := readCrypto(t, yaml)
	require.NoError(t, err)
	b, ok := set.blocks.effective("crypto.rsa", "python", 1)
	require.True(t, ok)
	assert.Equal(t, unknownAlgorithm, b.Algorithm)
	assert.Equal(t, "mode", b.ModeArg.Keyword)
}

func TestSkipBlockNeedsNoAlgorithm(t *testing.T) {
	yaml := strings.Replace(cryptoSig, "    crypto:\n      algorithm: RSA\n", "", 1)
	yaml = strings.Replace(yaml, "              operation: keygen\n              key_size: {index: 1, keyword: key_size}\n", "              skip: true\n", 1)
	yaml = strings.Replace(yaml, "            crypto:\n              operation: keygen\n              key_size: {index: 1, property: modulusLength}\n", "", 1)
	set, err := readCrypto(t, yaml)
	require.NoError(t, err)
	b, ok := set.blocks.effective("crypto.rsa", "python", 0)
	require.True(t, ok)
	assert.True(t, b.Skip)
}

func TestEmbeddedSignaturesStillLoad(t *testing.T) {
	set, err := loadSignatures()
	require.NoError(t, err)
	assert.GreaterOrEqual(t, len(set.signatures), 200)
	for _, s := range set.signatures {
		assert.NotContains(t, s.String(), "crypto:", s.GetId())
	}
}

// TestParseWithADefaultAlgorithmNeedsArgs keeps a default algorithm from a
// string that the parser cannot read: the condition must check the parse
// slot with an args list, so the call matches only for the strings of the
// algorithm.
func TestParseWithADefaultAlgorithmNeedsArgs(t *testing.T) {
	sig := func(args string) string {
		return `signatures:
  - id: crypto.aes
    vendor: ""
    product: AES
    tags: [cryptography]
    languages:
      java:
        match: any
        conditions:
          - type: call
            value: javax.crypto.Cipher.getInstance
` + args + `            crypto:
              parse: {slot: {index: 0}, parser: jca-transformation}
    crypto:
      algorithm: AES
`
	}
	_, err := readCrypto(t, sig(""))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "args")

	_, err = readCrypto(t, sig("            args: [{index: 1, values: [\"\\\"AES\\\"\"]}]\n"))
	assert.Error(t, err, "the args entry must check the index of the parse slot")

	_, err = readCrypto(t, sig("            args: [{index: 0, values: [\"\\\"AES\\\"\", \"\\\"AES/GCM/NoPadding\\\"\"]}]\n"))
	assert.NoError(t, err)
}

// TestEachArgsListIsCaptured holds that each condition with an args list
// and a crypto block captures the checked argument, so a variable with two
// names never keeps the default algorithm of one signature.
func TestEachArgsListIsCaptured(t *testing.T) {
	set, err := loadSignatures()
	require.NoError(t, err)
	n := 0
	for _, s := range set.signatures {
		for lang, l := range s.GetLanguages() {
			for i, c := range l.GetConditions() {
				b, ok := set.blocks.effective(s.GetId(), lang, i)
				if !ok || b.Skip || b.CA != nil {
					continue
				}
				for _, a := range c.GetArgs() {
					if len(a.GetValues()) == 0 {
						continue
					}
					n++
					require.NotNil(t, b.Checks, "%s %s condition %d has an args list and no check", s.GetId(), lang, i)
					assert.True(t, slices.ContainsFunc(*b.Checks, func(ch argCheck) bool { return ch.Index == int(a.GetIndex()) && slices.Equal(ch.Values, a.GetValues()) }),
						"%s %s condition %d does not capture argument %d", s.GetId(), lang, i, a.GetIndex())
				}
			}
		}
	}
	assert.Greater(t, n, 100, "the signature files have args lists")
}
