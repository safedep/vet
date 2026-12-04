package codeusage

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	cryptonames "github.com/safedep/vet/v2/internal/crypto/names"
	"github.com/safedep/vet/v2/report"
)

// assetFacts are the crypto facts of one occurrence.
type assetFacts struct {
	Algorithm   string
	Parameter   string
	KeyBits     int
	Hash        string
	Mode        string
	Padding     string
	Operation   string
	NotSecurity bool
}

// assetOf makes the facts of one match from the effective crypto block of
// its condition. It runs after the code index, so a change of names needs
// no new cache key. A skip block, a CA marker and a Go literal give no
// asset. A value that vet does not know leaves its field empty, also the
// algorithm: a call with an unknown algorithm stays in the inventory.
func assetOf(m Match, b cryptoBlock) (assetFacts, bool) {
	if b.Skip || b.CA != nil || m.Kind != "" {
		return assetFacts{}, false
	}
	f := assetFacts{Algorithm: b.Algorithm, Operation: b.Operation, Hash: b.Hash, Mode: b.Mode, Padding: b.Padding, Parameter: b.Curve}
	if b.Parse != nil {
		if s, ok := oneString(m.Slots[slotParse]); ok {
			f.parse(b.Parse.Parser, s)
		}
	}
	if b.KeySize != nil {
		if bits, ok := smallestBits(m.Slots[slotKeySize]); ok {
			f.Parameter = strconv.Itoa(bits)
		}
	}
	if b.CurveArg != nil {
		if c, ok := oneName(m.Slots[slotCurve], cryptonames.Curve); ok {
			f.Parameter = c
		}
	}
	if b.ModeArg != nil {
		if mode, ok := oneName(m.Slots[slotMode], cryptonames.Mode); ok {
			f.Mode = mode
		}
	}
	if f.Algorithm == unknownAlgorithm {
		f.Algorithm = ""
	}
	if b.HashArg != nil {
		if h, ok := oneName(m.Slots[slotHash], cryptonames.Hash); ok {
			f.Hash = h
		}
	}
	if b.NotSecurity != nil {
		if s, ok := oneString(m.Slots[slotNotSecurity]); ok && s == b.NotSecurity.Value {
			f.NotSecurity = true
		}
	}
	if f.Algorithm == "ECDH" {
		if a := cryptonames.KeyAgreementOfCurve(f.Parameter); a != "" {
			f.Algorithm, f.Parameter = a, ""
		}
	}
	f.KeyBits = cryptonames.KeyBits(f.Parameter)
	return f, true
}

// parse sets the facts that a parser reads from a string. A parser that
// does not know the string changes nothing.
func (f *assetFacts) parse(parser, s string) {
	set := func(dst *string, v string) {
		if v != "" {
			*dst = v
		}
	}
	switch parser {
	case "jca-transformation":
		a, p, mode, pad := cryptonames.ParseJCATransformation(s)
		if a != "" {
			f.Algorithm = a
			set(&f.Parameter, p)
			set(&f.Mode, mode)
			set(&f.Padding, pad)
		}
	case "jca-signature":
		if h, a, ok := cryptonames.ParseJCASignature(s); ok {
			f.Algorithm = a
			set(&f.Hash, h)
		}
	case "openssl-cipher":
		if a, p, mode, ok := cryptonames.ParseOpenSSLCipher(s); ok {
			f.Algorithm = a
			set(&f.Parameter, p)
			set(&f.Mode, mode)
		}
	case "jca-mac":
		if h, ok := cryptonames.ParseJCAMac(s); ok {
			f.Algorithm, f.Hash = "HMAC", h
		}
	case "algorithm-name":
		if a, ok := cryptonames.Algorithm(s); ok {
			f.Algorithm = a
		}
	case "hash-name":
		if h, ok := cryptonames.Hash(s); ok {
			f.Algorithm = h
		}
	}
}

// oneString returns the one literal string of a slot. A slot with a value
// that is not a literal, or with two different strings, is unknown.
func oneString(vs []SlotValue) (string, bool) {
	var out string
	for i, v := range vs {
		if !v.Literal {
			return "", false
		}
		s := unquote(v.Text)
		if i > 0 && s != out {
			return "", false
		}
		out = s
	}
	return out, len(vs) > 0
}

// smallestBits returns the smallest key size of a slot. Each value must be
// a literal number, so a function parameter makes the slot unknown.
func smallestBits(vs []SlotValue) (int, bool) {
	best := 0
	for _, v := range vs {
		n := cryptonames.KeyBits(unquote(v.Text))
		if !v.Literal || n == 0 {
			return 0, false
		}
		if best == 0 || n < best {
			best = n
		}
	}
	return best, best > 0
}

// oneName returns the one canonical name of a slot. A literal counts after
// unquote, and a name counts when names knows its namespace, as
// crypto//elliptic//P256. Two different names make the slot unknown.
func oneName(vs []SlotValue, known func(string) (string, bool)) (string, bool) {
	var out string
	for _, v := range vs {
		text := v.Text
		if v.Literal {
			text = unquote(text)
		}
		n, ok := known(text)
		if !ok || (out != "" && n != out) {
			return "", false
		}
		out = n
	}
	return out, out != ""
}

// unquote removes the quotes of a string literal: "x", 'x', a Go raw
// string `x`, a Python bytes literal b"x" and a Python triple quote
// """x""". Any other text stays as it is.
func unquote(s string) string {
	if len(s) >= 3 && (s[0] == 'b' || s[0] == 'B') && (s[1] == '"' || s[1] == '\'') {
		s = s[1:]
	}
	for _, q := range []string{`"""`, `'''`} {
		if len(s) >= 6 && strings.HasPrefix(s, q) && strings.HasSuffix(s, q) {
			return s[3 : len(s)-3]
		}
	}
	if len(s) >= 2 {
		switch q := s[0]; q {
		case '"', '\'', '`':
			if s[len(s)-1] == q {
				return s[1 : len(s)-1]
			}
		}
	}
	return s
}

// cryptoAssets keeps the crypto assets of one capability while group runs.
type cryptoAssets map[string]*report.CryptoAsset

// add adds the occurrence o of a match to the asset of its facts.
func (as cryptoAssets) add(m Match, blocks cryptoBlocks, o report.Occurrence) {
	if m.Condition < 0 {
		return
	}
	b, ok := blocks.effective(m.Signature.ID, m.ConditionLanguage, m.Condition)
	if !ok {
		return
	}
	f, ok := assetOf(m, b)
	if !ok {
		return
	}
	a := report.CryptoAsset{
		Algorithm: f.Algorithm, Parameter: f.Parameter, KeyBits: f.KeyBits, Hash: f.Hash, Mode: f.Mode,
		Padding: f.Padding, Operation: f.Operation,
	}
	key := a.Key()
	if as[key] == nil {
		a.Occurrences = []report.CryptoOccurrence{}
		as[key] = &a
	}
	as[key].Occurrences = append(as[key].Occurrences, report.CryptoOccurrence{
		Occurrence: o, Function: m.Function, NotSecurity: f.NotSecurity,
	})
}

// sorted returns the assets in key order, each with its occurrences in
// file, line and column order.
func (as cryptoAssets) sorted() []report.CryptoAsset {
	if len(as) == 0 {
		return nil
	}
	out := make([]report.CryptoAsset, 0, len(as))
	for _, a := range as {
		slices.SortFunc(a.Occurrences, func(x, y report.CryptoOccurrence) int {
			return cmp.Or(cmp.Compare(x.File, y.File), cmp.Compare(x.Line, y.Line), cmp.Compare(x.Column, y.Column), cmp.Compare(x.Callee, y.Callee))
		})
		out = append(out, *a)
	}
	slices.SortFunc(out, func(x, y report.CryptoAsset) int { return cmp.Compare(x.Key(), y.Key()) })
	return out
}
