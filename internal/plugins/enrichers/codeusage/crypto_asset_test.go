package codeusage

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/crypto/rules"
	"github.com/safedep/vet/v2/report"
)

func TestUnquote(t *testing.T) {
	cases := map[string]string{
		`"AES/ECB/PKCS5Padding"`: "AES/ECB/PKCS5Padding",
		`'sha1'`:                 "sha1",
		"`P-256`":                "P-256",
		`b"md5"`:                 "md5",
		`B'md5'`:                 "md5",
		`"""md5"""`:              "md5",
		`'''md5'''`:              "md5",
		`b"""md5"""`:             "md5",
		`b`:                      "b",
		`2048`:                   "2048",
		`"`:                      `"`,
		`'x"`:                    `'x"`,
		`""`:                     "",
	}
	for in, want := range cases {
		assert.Equal(t, want, unquote(in), in)
	}
}

func idx(i int) *int { return &i }

func lit(texts ...string) []SlotValue {
	out := make([]SlotValue, 0, len(texts))
	for _, s := range texts {
		out = append(out, SlotValue{Text: s, Literal: true})
	}
	return out
}

func TestAssetOf(t *testing.T) {
	rsa := cryptoBlock{Algorithm: "RSA", Operation: "keygen", KeySize: &slot{Index: idx(1), Keyword: "key_size"}}
	ecdsa := cryptoBlock{Algorithm: "ECDSA", Operation: "keygen", CurveArg: &slot{Index: idx(0)}}
	hmac := cryptoBlock{Algorithm: "HMAC", Operation: "mac", HashArg: &slot{Index: idx(2)}}
	md5 := cryptoBlock{Algorithm: "MD5", Operation: "hash", NotSecurity: &slotValue{Slot: slot{Keyword: "usedforsecurity"}, Value: "False"}}
	parse := func(p string) cryptoBlock {
		return cryptoBlock{Operation: "encrypt", Parse: &parseSlot{Slot: slot{Index: idx(0)}, Parser: p}}
	}
	cases := []struct {
		name  string
		block cryptoBlock
		slots map[string][]SlotValue
		kind  string
		want  assetFacts
		ok    bool
	}{
		{"literal size", rsa, map[string][]SlotValue{slotKeySize: lit("2048")}, "", assetFacts{Algorithm: "RSA", Parameter: "2048", KeyBits: 2048, Operation: "keygen"}, true},
		{"no size value", rsa, nil, "", assetFacts{Algorithm: "RSA", Operation: "keygen"}, true},
		{"two sizes take the smallest", rsa, map[string][]SlotValue{slotKeySize: lit("4096", "1024", "2048")}, "", assetFacts{Algorithm: "RSA", Parameter: "1024", KeyBits: 1024, Operation: "keygen"}, true},
		{"a size and a name is unknown", rsa, map[string][]SlotValue{slotKeySize: {{Text: "2048", Literal: true}, {Text: "a.py//make//bits"}}}, "", assetFacts{Algorithm: "RSA", Operation: "keygen"}, true},
		{"a parameter namespace is unknown", rsa, map[string][]SlotValue{slotKeySize: {{Text: "a.go//gen//bits"}}}, "", assetFacts{Algorithm: "RSA", Operation: "keygen"}, true},
		{"a size that is not a number is unknown", rsa, map[string][]SlotValue{slotKeySize: lit(`"big"`)}, "", assetFacts{Algorithm: "RSA", Operation: "keygen"}, true},
		{"a curve namespace that names knows", ecdsa, map[string][]SlotValue{slotCurve: {{Text: "crypto//elliptic//P256"}}}, "", assetFacts{Algorithm: "ECDSA", Parameter: "P-256", Operation: "keygen"}, true},
		{"a quoted curve", ecdsa, map[string][]SlotValue{slotCurve: lit(`'prime256v1'`)}, "", assetFacts{Algorithm: "ECDSA", Parameter: "P-256", Operation: "keygen"}, true},
		{"two names of one curve", ecdsa, map[string][]SlotValue{slotCurve: append(lit(`"secp256r1"`), SlotValue{Text: "crypto//elliptic//P256"})}, "", assetFacts{Algorithm: "ECDSA", Parameter: "P-256", Operation: "keygen"}, true},
		{"two curves give unknown", ecdsa, map[string][]SlotValue{slotCurve: {{Text: "crypto//elliptic//P256"}, {Text: "crypto//elliptic//P384"}}}, "", assetFacts{Algorithm: "ECDSA", Operation: "keygen"}, true},
		{"an unknown curve name", ecdsa, map[string][]SlotValue{slotCurve: {{Text: "a.go//gen//curve"}}}, "", assetFacts{Algorithm: "ECDSA", Operation: "keygen"}, true},
		{"a hash argument", hmac, map[string][]SlotValue{slotHash: {{Text: "hashlib//sha1"}}}, "", assetFacts{Algorithm: "HMAC", Hash: "SHA-1", Operation: "mac"}, true},
		{"a JCA transformation", parse("jca-transformation"), map[string][]SlotValue{slotParse: lit(`"AES/ECB/PKCS5Padding"`)}, "", assetFacts{Algorithm: "AES", Mode: "ECB", Padding: "PKCS5", Operation: "encrypt"}, true},
		{"a JCA transformation with a size", parse("jca-transformation"), map[string][]SlotValue{slotParse: lit(`"AES_256/GCM/NoPadding"`)}, "", assetFacts{Algorithm: "AES", Parameter: "256", KeyBits: 256, Mode: "GCM", Padding: "None", Operation: "encrypt"}, true},
		{"SHA1withRSA", cryptoBlock{Operation: "sign", Parse: &parseSlot{Slot: slot{Index: idx(0)}, Parser: "jca-signature"}}, map[string][]SlotValue{slotParse: lit(`"SHA1withRSA"`)}, "", assetFacts{Algorithm: "RSA", Hash: "SHA-1", Operation: "sign"}, true},
		{"an OpenSSL cipher name", parse("openssl-cipher"), map[string][]SlotValue{slotParse: lit(`'aes-256-gcm'`)}, "", assetFacts{Algorithm: "AES", Parameter: "256", KeyBits: 256, Mode: "GCM", Operation: "encrypt"}, true},
		{"a hash name", cryptoBlock{Operation: "hash", Parse: &parseSlot{Slot: slot{Index: idx(0)}, Parser: "hash-name"}}, map[string][]SlotValue{slotParse: lit(`"md5"`)}, "", assetFacts{Algorithm: "MD5", Operation: "hash"}, true},
		{"a parse with no value does not keep the block algorithm", cryptoBlock{Algorithm: "AES", Operation: "encrypt", Parse: &parseSlot{Slot: slot{Index: idx(0)}, Parser: "jca-transformation"}}, nil, "", assetFacts{Operation: "encrypt"}, true},
		{"a choice of a name and a literal is not the literal", cryptoBlock{Algorithm: "SHA-256", Operation: "hash", Parse: &parseSlot{Slot: slot{Index: idx(0)}, Parser: "hash-name"}}, map[string][]SlotValue{slotParse: {{Text: "a.ts//R//constructor//options//hashAlgo"}, {Text: "'sha256'", Literal: true}}}, "", assetFacts{Operation: "hash"}, true},
		{"a literal that the parser does not read keeps the block algorithm", cryptoBlock{Algorithm: "DSA", Operation: "sign", Parse: &parseSlot{Slot: slot{Index: idx(0)}, Parser: "jca-signature"}}, map[string][]SlotValue{slotParse: lit(`"DSA"`)}, "", assetFacts{Algorithm: "DSA", Operation: "sign"}, true},
		{"a node-forge cipher name", cryptoBlock{Algorithm: unknownAlgorithm, Parse: &parseSlot{Slot: slot{Index: idx(0)}, Parser: "forge-cipher"}}, map[string][]SlotValue{slotParse: lit(`'3DES-CBC'`)}, "", assetFacts{Algorithm: "3DES", Mode: "CBC"}, true},
		{"a parse of a name gives an unknown algorithm", parse("jca-transformation"), map[string][]SlotValue{slotParse: {{Text: "A.java//A//f//t"}}}, "", assetFacts{Operation: "encrypt"}, true},
		{"a name that names knows is still a name", cryptoBlock{Operation: "hash", Parse: &parseSlot{Slot: slot{Index: idx(0)}, Parser: "hash-name"}}, map[string][]SlotValue{slotParse: {{Text: "hashlib//md5"}}}, "", assetFacts{Operation: "hash"}, true},
		{"a parse with two strings gives an unknown algorithm", parse("openssl-cipher"), map[string][]SlotValue{slotParse: lit(`'aes-128-gcm'`, `'des-ede3-cbc'`)}, "", assetFacts{Operation: "encrypt"}, true},
		{"two hash names give an unknown algorithm", cryptoBlock{Operation: "hash", Parse: &parseSlot{Slot: slot{Index: idx(0)}, Parser: "hash-name"}}, map[string][]SlotValue{slotParse: lit(`'md5'`, `'sha256'`)}, "", assetFacts{Operation: "hash"}, true},
		{"a string that the parser does not know", cryptoBlock{Operation: "hash", Parse: &parseSlot{Slot: slot{Index: idx(0)}, Parser: "hash-name"}}, map[string][]SlotValue{slotParse: lit(`"SHA"`)}, "", assetFacts{Operation: "hash"}, true},
		{"a bytes literal", cryptoBlock{Operation: "hash", Parse: &parseSlot{Slot: slot{Index: idx(0)}, Parser: "hash-name"}}, map[string][]SlotValue{slotParse: lit(`b"md5"`)}, "", assetFacts{Algorithm: "MD5", Operation: "hash"}, true},
		{"ECDH over Curve25519 is X25519", cryptoBlock{Algorithm: "ECDH", Operation: "key-agree", CurveArg: &slot{Index: idx(0)}}, map[string][]SlotValue{slotCurve: {{Text: "crypto//ecdh//X25519"}}}, "", assetFacts{Algorithm: "X25519", Operation: "key-agree"}, true},
		{"ECDH over Curve448 is X448", cryptoBlock{Algorithm: "ECDH", Operation: "key-agree", CurveArg: &slot{Index: idx(0)}}, map[string][]SlotValue{slotCurve: lit(`'X448'`)}, "", assetFacts{Algorithm: "X448", Operation: "key-agree"}, true},
		{"ECDSA over Curve25519 is not Ed25519", cryptoBlock{Algorithm: "ECDSA", Operation: "sign", CurveArg: &slot{Index: idx(0)}}, map[string][]SlotValue{slotCurve: {{Text: "crypto//ecdh//X25519"}}}, "", assetFacts{Algorithm: "ECDSA", Parameter: "Curve25519", Operation: "sign"}, true},
		{"ECDH over two curves stays ECDH", cryptoBlock{Algorithm: "ECDH", Operation: "key-agree", CurveArg: &slot{Index: idx(0)}}, map[string][]SlotValue{slotCurve: {{Text: "crypto//ecdh//X25519"}, {Text: "crypto//ecdh//P256"}}}, "", assetFacts{Algorithm: "ECDH", Operation: "key-agree"}, true},
		{"not_security", md5, map[string][]SlotValue{slotNotSecurity: lit("False")}, "", assetFacts{Algorithm: "MD5", Operation: "hash", NotSecurity: true}, true},
		{"not_security with another value", md5, map[string][]SlotValue{slotNotSecurity: lit("True")}, "", assetFacts{Algorithm: "MD5", Operation: "hash"}, true},
		{"not_security of a name", md5, map[string][]SlotValue{slotNotSecurity: {{Text: "a.py//f//flag"}}}, "", assetFacts{Algorithm: "MD5", Operation: "hash"}, true},
		{"a fixed mode and curve", cryptoBlock{Algorithm: "ECDH", Operation: "key-agree", Curve: "P-384"}, nil, "", assetFacts{Algorithm: "ECDH", Parameter: "P-384", Operation: "key-agree"}, true},
		{"a mode argument", cryptoBlock{Algorithm: "AES", ModeArg: &slot{Index: idx(1), Keyword: "mode"}}, map[string][]SlotValue{slotMode: {{Text: "Crypto//Cipher//AES//MODE_ECB"}}}, "", assetFacts{Algorithm: "AES", Mode: "ECB"}, true},
		{"a mode argument of a name", cryptoBlock{Algorithm: "AES", ModeArg: &slot{Index: idx(1)}}, map[string][]SlotValue{slotMode: {{Text: "a.py//f//mode"}}}, "", assetFacts{Algorithm: "AES"}, true},
		{"an algorithm that the block says is unknown", cryptoBlock{Algorithm: unknownAlgorithm, Operation: "hash"}, nil, "", assetFacts{Operation: "hash"}, true},
		{"a JCA Mac name", cryptoBlock{Algorithm: "HMAC", Operation: "mac", Parse: &parseSlot{Slot: slot{Index: idx(0)}, Parser: "jca-mac"}}, map[string][]SlotValue{slotParse: lit(`"HmacSHA1"`)}, "", assetFacts{Algorithm: "HMAC", Hash: "SHA-1", Operation: "mac"}, true},
		{"an algorithm name", cryptoBlock{Algorithm: unknownAlgorithm, Operation: "keygen", Parse: &parseSlot{Slot: slot{Index: idx(0)}, Parser: "algorithm-name"}}, map[string][]SlotValue{slotParse: lit(`"Ed25519"`)}, "", assetFacts{Algorithm: "Ed25519", Operation: "keygen"}, true},
		{"a JCA KeyGenerator name of an HMAC key", cryptoBlock{Algorithm: unknownAlgorithm, Operation: "keygen", Parse: &parseSlot{Slot: slot{Index: idx(0)}, Parser: "algorithm-name"}}, map[string][]SlotValue{slotParse: lit(`"HmacSHA256"`)}, "", assetFacts{Algorithm: "HMAC", Hash: "SHA-256", Operation: "keygen"}, true},
		{"an algorithm name that names does not know", cryptoBlock{Algorithm: unknownAlgorithm, Operation: "keygen", Parse: &parseSlot{Slot: slot{Index: idx(0)}, Parser: "algorithm-name"}}, map[string][]SlotValue{slotParse: lit(`"ECC"`)}, "", assetFacts{Operation: "keygen"}, true},
		{"skip", cryptoBlock{Algorithm: "ECDSA", Skip: true}, nil, "", assetFacts{}, false},
		{"a CA marker gives no asset", cryptoBlock{Algorithm: "RSA", CA: &slotValue{Slot: slot{Field: "IsCA"}, Value: "true"}}, nil, "", assetFacts{}, false},
		{"a Go literal gives no asset", cryptoBlock{Algorithm: "RSA"}, nil, "literal", assetFacts{}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := assetOf(Match{Slots: c.slots, Kind: c.kind, Callee: "x//call"}, c.block)
			assert.Equal(t, c.ok, ok)
			assert.Equal(t, c.want, got)
		})
	}
}

// groupBlocks are the blocks of the test signatures of group.
var groupBlocks = cryptoBlocks{
	{id: "crypto.rsa", condition: -1}:                           {Algorithm: "RSA"},
	{id: "crypto.rsa", language: "python", condition: 0}:        {Operation: "keygen", KeySize: &slot{Index: idx(1)}},
	{id: "crypto.rsa", language: "python", condition: 1}:        {Operation: "sign"},
	{id: "crypto.md5", condition: -1}:                           {Algorithm: "MD5", Operation: "hash"},
	{id: "crypto.ecdsa", language: "python", condition: 0}:      {Algorithm: "ECDSA", Skip: true},
	{id: "crypto.ecdsa", language: "python", condition: 1}:      {Algorithm: "ECDSA", Operation: "sign"},
	{id: "crypto.unused", language: "javascript", condition: 0}: {Algorithm: "AES"},
}

func cryptoMatch(id, file string, line, cond int, function string, slots map[string][]SlotValue) Match {
	return Match{
		Signature: Signature{ID: id, Product: id, Tags: []string{"cryptography"}}, FilePath: file, Line: line, Column: 1,
		Language: "python", ConditionLanguage: "python", Callee: id + "//call", Function: function, Condition: cond, Slots: slots,
	}
}

func TestGroupMakesOneAssetForEachKey(t *testing.T) {
	ms := []Match{
		cryptoMatch("crypto.rsa", "b.py", 9, 0, "gen", map[string][]SlotValue{slotKeySize: lit("2048")}),
		cryptoMatch("crypto.rsa", "a.py", 3, 0, "", map[string][]SlotValue{slotKeySize: lit("2048")}),
		cryptoMatch("crypto.rsa", "a.py", 5, 0, "", map[string][]SlotValue{slotKeySize: lit("4096")}),
		cryptoMatch("crypto.rsa", "a.py", 7, 1, "Signer.sign", nil),
		cryptoMatch("crypto.rsa", "a.py", 8, -1, "", nil),
		cryptoMatch("crypto.ecdsa", "a.py", 2, 0, "", nil),
		cryptoMatch("crypto.ecdsa", "a.py", 4, 1, "", nil),
		cryptoMatch("crypto.md5", "a.py", 6, 0, "", nil),
		{Signature: Signature{ID: "openai.client", Tags: []string{"ai"}}, FilePath: "a.py", Line: 1, Condition: -1},
	}
	caps := group(ms, groupBlocks)

	rsa := caps["crypto.rsa"]
	require.NotNil(t, rsa)
	require.Len(t, rsa.CryptoAssets, 3)
	var keys []string
	for _, a := range rsa.CryptoAssets {
		keys = append(keys, a.Key())
		assert.Empty(t, a.Status, "with no profile an asset has no status")
	}
	assert.IsIncreasing(t, keys, "the assets are in key order")
	assert.Equal(t, "RSA-2048", rsa.CryptoAssets[0].Label())
	assert.Equal(t, "keygen", rsa.CryptoAssets[0].Operation)
	occ := rsa.CryptoAssets[0].Occurrences
	require.Len(t, occ, 2)
	assert.Equal(t, "a.py", occ[0].File, "the occurrences are in file and line order")
	assert.Equal(t, "b.py", occ[1].File)
	assert.Equal(t, "gen", occ[1].Function)
	assert.Equal(t, "RSA-4096", rsa.CryptoAssets[1].Label())
	assert.Equal(t, "sign", rsa.CryptoAssets[2].Operation)
	assert.Equal(t, "Signer.sign", rsa.CryptoAssets[2].Occurrences[0].Function)
	assert.Len(t, rsa.Occurrences, 5, "the capability keeps each call, also the call with no block")

	ecdsa := caps["crypto.ecdsa"]
	require.Len(t, ecdsa.CryptoAssets, 1, "the skip condition gives no asset")
	assert.Equal(t, 4, ecdsa.CryptoAssets[0].Occurrences[0].Line)

	require.Len(t, caps["crypto.md5"].CryptoAssets, 1, "the signature block gives the asset")
	assert.Empty(t, caps["openai.client"].CryptoAssets, "a signature with no block gives no asset")
}

func TestAssetOccurrencesHaveNoCap(t *testing.T) {
	var ms []Match
	for i := 1; i <= 30; i++ {
		ms = append(ms, cryptoMatch("crypto.md5", "a.py", i, 0, "", nil))
	}
	c := group(ms, groupBlocks)["crypto.md5"]
	require.NotNil(t, c)
	assert.Len(t, c.Occurrences, maxOccurrences)
	require.Len(t, c.CryptoAssets, 1)
	assert.Len(t, c.CryptoAssets[0].Occurrences, 30)
}

func TestAnImportGivesNoAsset(t *testing.T) {
	_, ok := assetOf(Match{Callee: "crypto//md5//*"}, cryptoBlock{Algorithm: "MD5", Operation: "hash"})
	assert.False(t, ok, "a blank import of crypto/md5 is no hash call")
	_, ok = assetOf(Match{Callee: "crypto//md5//Sum"}, cryptoBlock{Algorithm: "MD5", Operation: "hash"})
	assert.True(t, ok)
}

func TestOneCallIsOneOccurrence(t *testing.T) {
	a := cryptoMatch("crypto.md5", "A.java", 7, 0, "", nil)
	b := a
	b.Callee = "javax//crypto//spec//SecretKeySpec"
	c := group([]Match{a, b}, groupBlocks)["crypto.md5"]
	require.Len(t, c.CryptoAssets, 1)
	assert.Len(t, c.CryptoAssets[0].Occurrences, 1, "two callees of one call site are one occurrence")
	assert.Len(t, c.Occurrences, 2, "the capability of today keeps both rows")
}

func TestProfileOnlySignaturesNeedAProfile(t *testing.T) {
	dyn := Match{Signature: Signature{ID: "crypto.by-name.hash", Tags: []string{"cryptography", profileOnlyTag}}, FilePath: "a.java", Line: 3, Column: 5, Condition: 0, ConditionLanguage: "java"}
	md5 := Match{Signature: Signature{ID: "crypto.md5", Tags: []string{"cryptography", "weak"}}, FilePath: "a.java", Line: 4, Column: 5}
	md5Dyn := dyn
	md5Dyn.Line = 4

	assert.Equal(t, []Match{md5}, visibleMatches([]Match{dyn, md5, md5Dyn}, false), "with no profile a profile-only signature adds nothing")

	got := visibleMatches([]Match{dyn, md5, md5Dyn}, true)
	require.Len(t, got, 2, "a profile-only match of a call that another signature matches goes")
	assert.Equal(t, md5, got[1])
	assert.Equal(t, "crypto.by-name.hash", got[0].Signature.ID)
	assert.Equal(t, []string{"cryptography"}, got[0].Signature.Tags, "the profile-only tag is not a capability tag")
	assert.Equal(t, []string{"cryptography", profileOnlyTag}, dyn.Signature.Tags, "the input is not changed")
}

func TestX25519HasOneAssetInEachSpelling(t *testing.T) {
	ecdh, ok := assetOf(Match{Slots: map[string][]SlotValue{slotCurve: {{Text: "crypto//ecdh//X25519"}}}}, cryptoBlock{Algorithm: "ECDH", Operation: "key-agree", CurveArg: &slot{Index: idx(0)}})
	require.True(t, ok)
	x25519, ok := assetOf(Match{}, cryptoBlock{Algorithm: "X25519", Operation: "key-agree"})
	require.True(t, ok)
	assert.Equal(t, x25519, ecdh)
	for _, name := range rules.Profiles() {
		p, err := rules.ProfileNamed(name)
		require.NoError(t, err)
		a := p.Judge(rules.Use{Algorithm: ecdh.Algorithm, Parameter: ecdh.Parameter, Operation: ecdh.Operation})
		b := p.Judge(rules.Use{Algorithm: x25519.Algorithm, Parameter: x25519.Parameter, Operation: x25519.Operation})
		assert.Equal(t, b.Rule, a.Rule, name)
		assert.Equal(t, b.Status, a.Status, name)
	}
}

// TestCryptoBlocksChangeNoCapabilityField checks that a crypto block adds
// crypto assets and changes no other field of a capability.
// TestCapabilitiesOfTheFixturesAreUnchanged pins the capabilities of the
// fixtures to the output of origin/v2.
func TestCryptoBlocksChangeNoCapabilityField(t *testing.T) {
	var ms []Match
	for i := 1; i <= 25; i++ {
		ms = append(ms, cryptoMatch("crypto.rsa", fmt.Sprintf("f%d.py", i%3), i, i%2, "", map[string][]SlotValue{slotKeySize: lit("2048")}))
	}
	ms = append(ms, cryptoMatch("crypto.md5", "a.py", 1, 0, "", nil))
	with, without := group(ms, groupBlocks), group(ms, nil)
	require.Len(t, with, len(without))
	for id, c := range with {
		got := *c
		got.CryptoAssets = nil
		assert.Equal(t, *without[id], got, id)
		assert.Empty(t, without[id].CryptoAssets)
	}
}

func TestOccurrenceInATestFileIsMarked(t *testing.T) {
	app := cryptoMatch("crypto.md5", "src/Main.java", 7, 0, "", nil)
	test := cryptoMatch("crypto.md5", "src/test/java/MainTest.java", 9, 0, "", nil)
	c := group([]Match{app, test}, groupBlocks)["crypto.md5"]
	require.Len(t, c.CryptoAssets, 1)
	got := map[string]bool{}
	for _, o := range c.CryptoAssets[0].Occurrences {
		got[o.File] = o.Test
	}
	assert.Equal(t, map[string]bool{"src/Main.java": false, "src/test/java/MainTest.java": true}, got)
}

func TestCryptoTestFile(t *testing.T) {
	cases := []struct {
		file, language string
		want           bool
	}{
		{"src/test/java/MainTest.java", "java", true},
		{"tests/test_sign.py", "python", true},
		{"spec/sign.js", "javascript", true},
		{"spec/helpers/sign.rb", "ruby", true},
		{"spec/sign.ts", "typescript", true},
		// spec is a usual package name in Java and Kotlin, as javax.crypto.spec.
		{"src/main/java/com/acme/crypto/spec/KeyMaker.java", "java", false},
		{"src/main/kotlin/acme/spec/Keys.kt", "kotlin", false},
		{"app/spec/sign.py", "python", false},
		{"app/sign.py", "python", false},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, cryptoTestFile(tc.file, tc.language), tc.file)
	}
}

func TestAssetOfKeepsTheAlgorithmOnlyForOneCheckedLiteral(t *testing.T) {
	aes := cryptoBlock{Algorithm: "AES", Checks: &argChecks{{Index: 1, Values: []string{`"AES"`, `"aes"`}}}}
	cases := []struct {
		name  string
		slots map[string][]SlotValue
		want  string
	}{
		{"one literal in the list", map[string][]SlotValue{argSlot(0): lit(`"AES"`)}, "AES"},
		{"one literal twice", map[string][]SlotValue{argSlot(0): lit(`"AES"`, `"AES"`)}, "AES"},
		{"two names", map[string][]SlotValue{argSlot(0): lit(`"AES"`, `"DES"`)}, ""},
		{"a name that is not in the list", map[string][]SlotValue{argSlot(0): lit(`"Blowfish"`)}, ""},
		{"a value that is not a literal", map[string][]SlotValue{argSlot(0): {{Text: "alg"}}}, ""},
		{"a name whose text is in the list", map[string][]SlotValue{argSlot(0): {{Text: `"AES"`}}}, ""},
		{"no value", nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, ok := assetOf(Match{Slots: tc.slots}, aes)
			require.True(t, ok)
			assert.Equal(t, tc.want, f.Algorithm)
		})
	}
}

// severalBlocks are the blocks of three cipher signatures and three hash
// signatures, as in the signature files.
var severalBlocks = cryptoBlocks{
	{id: "crypto.des", condition: -1}:    {Algorithm: "DES"},
	{id: "crypto.3des", condition: -1}:   {Algorithm: "3DES"},
	{id: "crypto.aes", condition: -1}:    {Algorithm: "AES"},
	{id: "crypto.sha256", condition: -1}: {Algorithm: "SHA-256", Operation: "hash"},
	{id: "crypto.sha384", condition: -1}: {Algorithm: "SHA-384", Operation: "hash"},
	{id: "crypto.sha512", condition: -1}: {Algorithm: "SHA-512", Operation: "hash"},
}

func TestOneCallOfSeveralSignaturesIsOneAsset(t *testing.T) {
	cases := []struct {
		name  string
		ids   []string
		owner string
		want  report.CryptoAsset
	}{
		{"a name with three values", []string{"crypto.des", "crypto.aes", "crypto.3des"}, "crypto.3des", report.CryptoAsset{}},
		{"a callee with three values", []string{"crypto.sha512", "crypto.sha256", "crypto.sha384"}, "crypto.sha256", report.CryptoAsset{Operation: "hash"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var ms []Match
			for _, id := range tc.ids {
				ms = append(ms, cryptoMatch(id, "a.py", 3, 0, "", nil))
			}
			caps := group(ms, severalBlocks)
			for _, id := range tc.ids {
				require.NotNil(t, caps[id], "%s keeps its capability", id)
				if id != tc.owner {
					assert.Empty(t, caps[id].CryptoAssets, "%s gives no second asset for the call", id)
				}
			}
			require.Len(t, caps[tc.owner].CryptoAssets, 1)
			got := caps[tc.owner].CryptoAssets[0]
			assert.Len(t, got.Occurrences, 1)
			got.Occurrences = nil
			assert.Equal(t, tc.want, got, "the asset has only the facts that each match gives")
		})
	}
}

func TestOneCallOfTwoSignaturesWithOneAlgorithmKeepsIt(t *testing.T) {
	blocks := cryptoBlocks{
		{id: "crypto.a", condition: -1}: {Algorithm: "MD5", Operation: "hash"},
		{id: "crypto.b", condition: -1}: {Algorithm: "MD5", Operation: "hash"},
	}
	caps := group([]Match{cryptoMatch("crypto.b", "a.py", 3, 0, "", nil), cryptoMatch("crypto.a", "a.py", 3, 0, "", nil)}, blocks)
	require.Len(t, caps["crypto.a"].CryptoAssets, 1)
	assert.Equal(t, "MD5", caps["crypto.a"].CryptoAssets[0].Algorithm)
	assert.Empty(t, caps["crypto.b"].CryptoAssets)
}

// TestGroupIsLinear holds the growth of the time of one asset with many
// calls. A scan of the calls of each other occurrence made four times the
// calls take sixteen times the time. The test compares two sizes, so a
// slow machine does not fail it.
func TestGroupIsLinear(t *testing.T) {
	const n = 20_000
	took := func(calls int) time.Duration {
		ms := make([]Match, 0, calls)
		for i := range calls {
			ms = append(ms, cryptoMatch("crypto.md5", fmt.Sprintf("f%d.py", i/2000), i%2000+1, 0, "", nil))
		}
		best := time.Duration(1<<63 - 1)
		for range 3 {
			start := time.Now()
			c := group(ms, groupBlocks)["crypto.md5"]
			best = min(best, time.Since(start))
			require.Len(t, c.CryptoAssets[0].Occurrences, calls)
		}
		return best
	}
	small, large := took(n), took(4*n)
	assert.Less(t, float64(large), 8*float64(small), "4 times the calls take %s against %s", large, small)
}

func TestCallFactsJoinsEachMatchOfASharedSite(t *testing.T) {
	des := cryptoMatch("crypto.des", "a.py", 3, 0, "", nil)
	des2 := des
	des2.Callee = "other//spelling"
	aes := cryptoMatch("crypto.aes", "a.py", 3, 0, "", nil)
	aes2 := aes
	aes2.Callee = "other//spelling"
	got := callFacts([]Match{des, aes, des2, aes2}, severalBlocks)
	assert.Equal(t, map[int]assetFacts{1: {}}, got, "the first match of the first signature in id order holds the call, with no algorithm")
}

var descriptorBlocks = cryptoBlocks{
	{id: "crypto.rsa", condition: -1}:    {Algorithm: "RSA", Padding: "OAEP"},
	{id: "crypto.hmac", condition: -1}:   {Algorithm: "HMAC", Operation: "mac", Hash: "SHA-256"},
	{id: "crypto.sha1", condition: -1}:   {Algorithm: "SHA-1", Operation: "hash", Descriptor: true},
	{id: "crypto.sha256", condition: -1}: {Algorithm: "SHA-256", Operation: "hash", Descriptor: true},
}

// descriptor returns the match of a hash descriptor at column of line 3,
// in the call at column 1 of line 3.
func descriptor(id string, column int, direct bool) Match {
	m := cryptoMatch(id, "a.py", 3, 0, "", nil)
	m.Column = column
	m.Outer = &OuterCall{Line: 3, Column: 1, Direct: direct}
	return m
}

func TestADescriptorIsTheHashOfItsOuterCall(t *testing.T) {
	cases := []struct {
		name string
		ms   []Match
		want map[int]assetFacts
	}{
		{
			name: "an argument of the call gives the hash",
			ms:   []Match{cryptoMatch("crypto.rsa", "a.py", 3, 0, "", nil), descriptor("crypto.sha1", 20, true)},
			want: map[int]assetFacts{0: {Algorithm: "RSA", Padding: "OAEP", Hash: "SHA-1"}},
		},
		{
			name: "an argument of a call in the arguments gives no hash",
			ms:   []Match{cryptoMatch("crypto.rsa", "a.py", 3, 0, "", nil), descriptor("crypto.sha1", 20, false)},
			want: map[int]assetFacts{0: {Algorithm: "RSA", Padding: "OAEP"}},
		},
		{
			name: "the argument wins over the argument of a call in the arguments",
			ms: []Match{
				cryptoMatch("crypto.rsa", "a.py", 3, 0, "", nil), descriptor("crypto.sha256", 20, false), descriptor("crypto.sha1", 40, true),
			},
			want: map[int]assetFacts{0: {Algorithm: "RSA", Padding: "OAEP", Hash: "SHA-1"}},
		},
		{
			name: "the hash of the call stays",
			ms:   []Match{cryptoMatch("crypto.hmac", "a.py", 3, 0, "", nil), descriptor("crypto.sha1", 20, true)},
			want: map[int]assetFacts{0: {Algorithm: "HMAC", Operation: "mac", Hash: "SHA-256"}},
		},
		{
			name: "an outer call with no asset keeps the descriptor",
			ms:   []Match{cryptoMatch("crypto.pbkdf2", "a.py", 3, -1, "", nil), descriptor("crypto.sha1", 20, true)},
			want: map[int]assetFacts{1: {Algorithm: "SHA-1", Operation: "hash"}},
		},
		{
			name: "an outer call in another file keeps the descriptor",
			ms:   []Match{cryptoMatch("crypto.rsa", "b.py", 3, 0, "", nil), descriptor("crypto.sha1", 20, true)},
			want: map[int]assetFacts{0: {Algorithm: "RSA", Padding: "OAEP"}, 1: {Algorithm: "SHA-1", Operation: "hash"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, callFacts(tc.ms, descriptorBlocks))
		})
	}
}
