//go:build cgo

package codeusage

import (
	"context"
	"encoding/json"
	"testing"
	"testing/fstest"

	"github.com/safedep/code/lang"
	"github.com/safedep/code/parser"
	"github.com/safedep/code/plugin/callgraph"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// captureSigs are signatures with crypto blocks in each of the four
// languages of fixtureLanguages. They use only the stable shapes: a literal in the
// call, a keyword argument, a property of an object literal in the call,
// one local with one write, and a function parameter.
const captureSigs = `signatures:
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
      go:
        match: any
        conditions:
          - type: call
            value: crypto/rsa/*
          - type: call
            value: crypto/rsa/GenerateKey
            crypto:
              operation: keygen
              key_size: {index: 1}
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
            crypto:
              parse: {slot: {index: 0}, parser: jca-transformation}
  - id: crypto.md5
    vendor: ""
    product: MD5
    tags: [cryptography]
    languages:
      python:
        match: any
        conditions:
          - type: call
            value: hashlib.md5
  - id: crypto.sha1
    vendor: ""
    product: SHA-1
    tags: [cryptography]
    languages:
      python:
        match: any
        conditions:
          - type: call
            value: hashlib.sha1
            crypto:
              operation: hash
              not_security: {slot: {keyword: usedforsecurity}, value: "False"}
    crypto:
      algorithm: SHA-1
  - id: crypto.hmac
    vendor: ""
    product: HMAC
    tags: [cryptography]
    languages:
      javascript:
        match: any
        conditions:
          - type: call
            value: crypto/createHmac
            crypto:
              hash_arg: {index: 0}
      typescript:
        match: any
        conditions:
          - type: call
            value: crypto/createHmac
            crypto:
              hash_arg: {index: 1}
    crypto:
      algorithm: HMAC
      operation: mac
`

// matchSource runs the capture signatures on one source file.
func matchSource(t *testing.T, file, src string) []Match {
	t.Helper()
	set, err := readSignatures(fstest.MapFS{"cryptography/t.yaml": {Data: []byte(captureSigs)}})
	require.NoError(t, err)
	m, err := newSignatureMatcher(set)
	require.NoError(t, err)
	l, ok := lang.ResolveLanguageFromPath(file)
	require.True(t, ok, file)
	ctx := context.Background()
	tree, err := parser.ParseBytes(ctx, l, []byte(src), parser.WithFileName(file))
	require.NoError(t, err)
	t.Cleanup(tree.Close)
	graph, err := callgraph.Build(ctx, tree)
	require.NoError(t, err)
	ms, err := matches(m, graph)
	require.NoError(t, err)
	return ms
}

func matchAt(t *testing.T, ms []Match, line int) Match {
	t.Helper()
	for _, m := range ms {
		if m.Line == line {
			return m
		}
	}
	require.Failf(t, "no match", "no match on line %d in %+v", line, ms)
	return Match{}
}

func TestMatchKeepsTheSlotValues(t *testing.T) {
	py := "from cryptography.hazmat.primitives.asymmetric import rsa\n\n" +
		"def make(size):\n" +
		"    rsa.generate_private_key(65537, 2048)\n" +
		"    rsa.generate_private_key(public_exponent=65537, key_size=3072)\n" +
		"    rsa.generate_private_key(65537, size)\n"
	goSrc := "package a\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\n" +
		"func gen(bits int) {\n" +
		"\tn := 4096\n" +
		"\trsa.GenerateKey(rand.Reader, n)\n" +
		"\trsa.GenerateKey(rand.Reader, bits)\n" +
		"}\n"
	js := "const crypto = require('crypto');\n" +
		"function k() {\n" +
		"  crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n" +
		"}\n"
	java := "import javax.crypto.Cipher;\n" +
		"class A {\n" +
		"  void f() throws Exception {\n" +
		"    Cipher c = Cipher.getInstance(\"AES/ECB/PKCS5Padding\");\n" +
		"  }\n" +
		"}\n"
	sha1 := "import hashlib\n\nhashlib.sha1(b\"x\", usedforsecurity=False)\n"

	cases := []struct {
		name, file, src string
		line            int
		slot            string
		want            []SlotValue
	}{
		{"python positional literal", "a.py", py, 4, slotKeySize, []SlotValue{{Text: "2048", Literal: true}}},
		{"python keyword", "a.py", py, 5, slotKeySize, []SlotValue{{Text: "3072", Literal: true}}},
		{"go resolved local", "a.go", goSrc, 10, slotKeySize, []SlotValue{{Text: "4096", Literal: true}}},
		{"javascript property", "a.js", js, 3, slotKeySize, []SlotValue{{Text: "2048", Literal: true}}},
		{"java string", "A.java", java, 4, slotParse, []SlotValue{{Text: `"AES/ECB/PKCS5Padding"`, Literal: true}}},
		{"python keyword flag", "h.py", sha1, 3, slotNotSecurity, []SlotValue{{Text: "False", Literal: true}}},
		{"typescript takes the javascript block", "a.ts", js, 3, slotKeySize, []SlotValue{{Text: "2048", Literal: true}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := matchAt(t, matchSource(t, c.file, c.src), c.line)
			assert.Equal(t, c.want, m.Slots[c.slot])
			assert.GreaterOrEqual(t, m.Condition, 0)
		})
	}

	t.Run("a function parameter is not a literal", func(t *testing.T) {
		for _, c := range []struct {
			file, src string
			line      int
			want      []SlotValue
		}{
			{"a.py", py, 6, []SlotValue{{Text: "a.py//make//size"}}},
			{"a.go", goSrc, 11, []SlotValue{{Text: "a.go//gen//bits"}}},
		} {
			m := matchAt(t, matchSource(t, c.file, c.src), c.line)
			assert.Equal(t, c.want, m.Slots[slotKeySize], "%s:%d", c.file, c.line)
			blocks, err := readSignatures(fstest.MapFS{"cryptography/t.yaml": {Data: []byte(captureSigs)}})
			require.NoError(t, err)
			assets := group([]Match{m}, blocks.blocks)["crypto.rsa"].CryptoAssets
			require.Len(t, assets, 1)
			assert.Empty(t, assets[0].Parameter, "a parameter gives no key size")
		}
	})
}

func TestMatchTakesTheBlockOfTheMatchedLanguage(t *testing.T) {
	js := "const crypto = require('crypto');\nfunction k() {\n  return crypto.createHmac('sha1', 'sha256');\n}\n"
	ts := "import * as crypto from 'crypto';\nfunction k() {\n  return crypto.createHmac('sha1', 'sha256');\n}\n"
	jsMatch := matchAt(t, matchSource(t, "a.js", js), 3)
	assert.Equal(t, "javascript", jsMatch.ConditionLanguage)
	assert.Equal(t, []SlotValue{{Text: "'sha1'", Literal: true}}, jsMatch.Slots[slotHash])

	tsMatch := matchAt(t, matchSource(t, "a.ts", ts), 3)
	assert.Equal(t, "typescript", tsMatch.Language)
	assert.Equal(t, "typescript", tsMatch.ConditionLanguage, "a signature with its own typescript key keeps its own blocks")
	assert.Equal(t, []SlotValue{{Text: "'sha256'", Literal: true}}, tsMatch.Slots[slotHash])

	rsa := "import * as crypto from 'crypto';\nfunction k() {\n  crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n}\n"
	m := matchAt(t, matchSource(t, "b.ts", rsa), 3)
	assert.Equal(t, "javascript", m.ConditionLanguage, "a typescript file under a javascript-only signature takes the javascript block")
	set, err := readSignatures(fstest.MapFS{"cryptography/t.yaml": {Data: []byte(captureSigs)}})
	require.NoError(t, err)
	assets := group([]Match{m}, set.blocks)["crypto.rsa"].CryptoAssets
	require.Len(t, assets, 1)
	assert.Equal(t, "RSA-2048", assets[0].Label())
	assert.Equal(t, "keygen", assets[0].Operation)
}

func TestChoiceBetter(t *testing.T) {
	explicit := func(i int) choice { return choice{index: i} }
	wildcard := func(i int) choice { return choice{index: i, wildcard: true} }
	cases := []struct {
		name string
		c, o choice
		want bool
	}{
		{"explicit over a wildcard before it", explicit(1), wildcard(0), true},
		{"explicit over a wildcard after it", explicit(0), wildcard(1), true},
		{"a wildcard never wins over explicit", wildcard(0), explicit(1), false},
		{"of two explicit, the first wins", explicit(0), explicit(1), true},
		{"of two explicit, a later one loses", explicit(2), explicit(1), false},
		{"of two wildcards, the first wins", wildcard(0), wildcard(3), true},
		{"a condition does not beat itself", explicit(1), explicit(1), false},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, c.c.better(c.o), c.name)
	}
}

func TestMatchKeepsTheFunction(t *testing.T) {
	src := "import hashlib\n\n" +
		"hashlib.sha1(b\"top\")\n\n" +
		"class Signer:\n" +
		"    def sign(self, data):\n" +
		"        return hashlib.sha1(data)\n\n" +
		"def outer():\n" +
		"    def inner(x):\n" +
		"        return hashlib.sha1(x)\n" +
		"    return inner\n"
	ms := matchSource(t, "pkg/h.py", src)
	assert.Empty(t, matchAt(t, ms, 3).Function, "a top level call has no function")
	assert.Equal(t, "Signer.sign", matchAt(t, ms, 7).Function)
	assert.Equal(t, "outer.inner", matchAt(t, ms, 11).Function)

	goSrc := "package a\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc gen() {\n\trsa.GenerateKey(rand.Reader, 2048)\n}\n"
	assert.Equal(t, "gen", matchAt(t, matchSource(t, "x/a.go", goSrc), 9).Function)
}

func TestExplicitConditionWinsOverAWildcard(t *testing.T) {
	src := "package a\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc gen() {\n\trsa.GenerateKey(rand.Reader, 2048)\n\trsa.EncryptPKCS1v15(rand.Reader, nil, nil)\n}\n"
	ms := matchSource(t, "a.go", src)
	require.Len(t, ms, 2, "one match for each call")
	gen := matchAt(t, ms, 9)
	assert.Equal(t, 1, gen.Condition, "the explicit condition comes after the wildcard and wins")
	assert.Equal(t, []SlotValue{{Text: "2048", Literal: true}}, gen.Slots[slotKeySize])
	enc := matchAt(t, ms, 10)
	assert.Equal(t, 0, enc.Condition, "the wildcard gives the signature block")
	assert.Empty(t, enc.Slots)
}

func TestMatchWithNoBlockHasNoSlots(t *testing.T) {
	ms := matchSource(t, "m.py", "import hashlib\n\nhashlib.md5(b\"x\")\n")
	m := matchAt(t, ms, 3)
	assert.Equal(t, -1, m.Condition)
	assert.Nil(t, m.Slots)
	assert.Equal(t, "crypto.md5", m.Signature.ID)
}

func TestStoredArtifactRoundTrips(t *testing.T) {
	in := fileResult{Matches: []Match{{
		Signature: Signature{ID: "crypto.rsa"}, FilePath: "a.ts", Language: "typescript", Line: 4, Function: "Signer.sign",
		Condition: 2, ConditionLanguage: "javascript",
		Slots: map[string][]SlotValue{slotKeySize: {{Text: "2048", Literal: true}, {Text: "a.py//make//n"}}},
	}, {Signature: Signature{ID: "crypto.md5"}, FilePath: "a.py", Line: 9, Condition: -1}}}
	b, err := json.Marshal(in)
	require.NoError(t, err)
	var out fileResult
	require.NoError(t, json.Unmarshal(b, &out))
	assert.Equal(t, in, out)
}
