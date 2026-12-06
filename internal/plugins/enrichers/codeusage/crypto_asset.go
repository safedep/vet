package codeusage

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/safedep/code/fileindex"

	cryptonames "github.com/safedep/vet/v2/internal/crypto/names"
	"github.com/safedep/vet/v2/internal/pathglob"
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
	Root        bool
}

// assetOf makes the facts of one match from the effective crypto block of
// its condition. It runs after the code index, so a change of names needs
// no new cache key. A skip block, a CA marker and a Go literal give no
// asset. A value that vet does not know leaves its field empty, also the
// algorithm: a call with an unknown algorithm stays in the inventory.
func assetOf(m Match, b cryptoBlock) (assetFacts, bool) {
	if b.Skip || b.CA != nil || m.Kind != "" || strings.HasSuffix(m.Callee, "*") {
		return assetFacts{}, false
	}
	f := assetFacts{Algorithm: b.Algorithm, Operation: b.Operation, Hash: b.Hash, Mode: b.Mode, Padding: b.Padding, Parameter: b.Curve}
	if b.Parse != nil {
		// The default algorithm of a block holds only for a literal that
		// the args list of the condition names. A value that is not one
		// literal, as options.hashAlgo || 'sha256', is unknown.
		s, ok := oneString(m.Slots[slotParse])
		if !ok {
			f.Algorithm = ""
		} else {
			f.parse(b.Parse.Parser, s)
		}
	}
	if b.Checks != nil {
		for i, c := range *b.Checks {
			if !c.holds(m.Slots[argSlot(i)]) {
				f.Algorithm = ""
			}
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
	f.Root = m.Root && f.Operation == "keygen"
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
		// A JCA KeyGenerator names an HMAC key as HmacSHA256.
		if a, ok := cryptonames.Algorithm(s); ok {
			f.Algorithm = a
		} else if h, ok := cryptonames.ParseJCAMac(s); ok {
			f.Algorithm, f.Hash = "HMAC", h
		}
	case "forge-cipher":
		if a, mode, ok := cryptonames.ParseForgeCipher(s); ok {
			f.Algorithm = a
			set(&f.Mode, mode)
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

// holds reports whether the argument holds one literal, and the literal is
// in the values of the args entry. A variable with two names, or a value
// that is not a literal, does not tell the algorithm.
func (c argCheck) holds(vs []SlotValue) bool {
	if len(vs) == 0 {
		return false
	}
	for _, v := range vs {
		if !v.Literal || v.Text != vs[0].Text {
			return false
		}
	}
	return slices.Contains(c.Values, vs[0].Text)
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

// callSite is the place of one call.
type callSite struct {
	file         string
	line, column int
}

// add adds the occurrence o of a match with the facts f to the asset of
// its facts. test says that the file is a test file. callFacts gives each
// call site once, so add does not look for it in the asset.
func (as cryptoAssets) add(m Match, f assetFacts, o report.Occurrence, test bool) {
	a := report.CryptoAsset{
		Algorithm: f.Algorithm, Parameter: f.Parameter, KeyBits: f.KeyBits, Hash: f.Hash, Mode: f.Mode,
		Padding: f.Padding, Operation: f.Operation, Root: f.Root,
	}
	key := a.Key()
	if as[key] == nil {
		a.Occurrences = []report.CryptoOccurrence{}
		as[key] = &a
	}
	as[key].Occurrences = append(as[key].Occurrences, report.CryptoOccurrence{
		Occurrence: o, Function: m.Function, NotSecurity: f.NotSecurity, Test: test,
	})
}

// callFacts gives the crypto facts of each match with an asset, by its
// index in ms. Each call site has one asset. Two conditions of one
// signature can give one call two callees, as SecretKeySpec and
// javax//crypto//spec//SecretKeySpec, and the first match holds the call.
// A call site that two or more signatures match is one asset:
// the first of the signatures in id order holds it, with the facts that
// all the matches give. A name with several values, or a callee with
// several targets, matches the signature of each one, so the algorithm of
// the call is unknown. A hash descriptor in a crypto call gives no asset of
// its own.
func callFacts(ms []Match, blocks cryptoBlocks) map[int]assetFacts {
	out := make(map[int]assetFacts, len(ms))
	signatureAt := map[callSite]string{}
	shared := map[callSite][]int{}
	for i, m := range ms {
		if m.Condition < 0 {
			continue
		}
		b, ok := blocks.effective(m.Signature.ID, m.ConditionLanguage, m.Condition)
		if !ok {
			continue
		}
		f, ok := assetOf(m, b)
		if !ok {
			continue
		}
		site := callSite{m.FilePath, m.Line, m.Column}
		id, seen := signatureAt[site]
		switch {
		case !seen:
			signatureAt[site] = m.Signature.ID
		case id == m.Signature.ID:
			continue
		default:
			shared[site] = nil
		}
		out[i] = f
	}
	joinSharedSites(ms, out, shared)
	carryHashes(ms, out)
	return out
}

// joinSharedSites keeps one asset at each site that two or more signatures
// match, with the facts that all the matches give.
func joinSharedSites(ms []Match, out map[int]assetFacts, shared map[callSite][]int) {
	if len(shared) == 0 {
		return
	}
	for i := range ms {
		if _, ok := out[i]; !ok {
			continue
		}
		site := callSite{ms[i].FilePath, ms[i].Line, ms[i].Column}
		if idx, ok := shared[site]; ok {
			shared[site] = append(idx, i)
		}
	}
	for _, idx := range shared {
		owner := ms[idx[0]].Signature.ID
		common := out[idx[0]]
		for _, i := range idx[1:] {
			owner = min(owner, ms[i].Signature.ID)
			common = common.common(out[i])
		}
		held := false
		for _, i := range idx {
			if ms[i].Signature.ID == owner && !held {
				out[i], held = common, true
			} else {
				delete(out, i)
			}
		}
	}
}

// carryHashes removes the asset of each hash descriptor whose outer call
// has an asset. A descriptor that is an argument of the outer call itself
// gives its algorithm as the hash of that asset, when the asset has no
// hash. A descriptor in a call in the arguments, as the MGF1 of OAEP,
// gives no hash. A descriptor whose outer call has no asset keeps its own
// asset, so the inventory keeps the hash.
func carryHashes(ms []Match, out map[int]assetFacts) {
	at := map[callSite]int{}
	var descriptors []int
	for i := range out {
		if ms[i].Outer != nil {
			descriptors = append(descriptors, i)
		} else {
			at[callSite{ms[i].FilePath, ms[i].Line, ms[i].Column}] = i
		}
	}
	slices.Sort(descriptors)
	for _, i := range descriptors {
		o := ms[i].Outer
		j, ok := at[callSite{ms[i].FilePath, o.Line, o.Column}]
		if !ok {
			continue
		}
		if f := out[j]; o.Direct && f.Hash == "" {
			f.Hash = out[i].Algorithm
			out[j] = f
		}
		delete(out, i)
	}
}

// common keeps the facts that f and o share.
func (f assetFacts) common(o assetFacts) assetFacts {
	keep := func(a, b string) string {
		if a == b {
			return a
		}
		return ""
	}
	out := assetFacts{
		Algorithm: keep(f.Algorithm, o.Algorithm), Parameter: keep(f.Parameter, o.Parameter), Hash: keep(f.Hash, o.Hash),
		Mode: keep(f.Mode, o.Mode), Padding: keep(f.Padding, o.Padding), Operation: keep(f.Operation, o.Operation),
		NotSecurity: f.NotSecurity && o.NotSecurity, Root: f.Root && o.Root,
	}
	out.KeyBits = cryptonames.KeyBits(out.Parameter)
	return out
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

// profileOnlyTag marks a signature whose matches count only in a scan with
// a crypto profile, as a call that names its algorithm by a variable. A
// default scan then stays as it was before the crypto engine.
const profileOnlyTag = "profile-only"

// markerOnlyTag marks a signature whose matches only mark a function, as
// one that makes a CA certificate. Its matches never give a capability.
const markerOnlyTag = "marker-only"

// markRoots marks each match in the file and function of a CA marker, so
// a key that the function makes is a root key. The top level of a file is
// no function, so a script that makes a CA and a leaf marks no key. Java
// and JavaScript have no CA marker yet.
func markRoots(ms []Match, blocks cryptoBlocks) []Match {
	type function struct{ file, name string }
	ca := map[function]bool{}
	for _, m := range ms {
		if m.Condition < 0 {
			continue
		}
		b, ok := blocks.effective(m.Signature.ID, m.ConditionLanguage, m.Condition)
		if !ok || b.CA == nil {
			continue
		}
		if s, ok := oneString(m.Slots[slotCA]); ok && s == b.CA.Value && m.Function != "" {
			ca[function{m.FilePath, m.Function}] = true
		}
	}
	if len(ca) == 0 {
		return ms
	}
	out := slices.Clone(ms)
	for i := range out {
		out[i].Root = ca[function{out[i].FilePath, out[i].Function}]
	}
	return out
}

// visibleMatches returns the matches that a scan reports. A match of a
// marker-only signature goes. With no crypto profile, a match of a
// profile-only signature goes. With a profile, it goes when another
// signature matches the same call, so one call gives one asset. The
// profile-only tag is not a capability tag.
func visibleMatches(ms []Match, profile bool) []Match {
	type site struct {
		file         string
		line, column int
	}
	other := map[site]bool{}
	if profile && slices.ContainsFunc(ms, func(m Match) bool { return slices.Contains(m.Signature.Tags, profileOnlyTag) }) {
		for _, m := range ms {
			if !slices.Contains(m.Signature.Tags, profileOnlyTag) {
				other[site{m.FilePath, m.Line, m.Column}] = true
			}
		}
	}
	out := make([]Match, 0, len(ms))
	for _, m := range ms {
		if slices.Contains(m.Signature.Tags, markerOnlyTag) {
			continue
		}
		if !slices.Contains(m.Signature.Tags, profileOnlyTag) {
			out = append(out, m)
			continue
		}
		if !profile || other[site{m.FilePath, m.Line, m.Column}] {
			continue
		}
		m.Signature.Tags = slices.DeleteFunc(slices.Clone(m.Signature.Tags), func(t string) bool { return t == profileOnlyTag })
		out = append(out, m)
	}
	return out
}

// specLanguages are the languages whose tests live in a spec directory.
// A Java or Kotlin spec directory is a usual package, as javax.crypto.spec.
var specLanguages = []string{"javascript", "typescript", "ruby"}

// cryptoTestFile reports a test file for the crypto use checks. A test
// file lowers a crypto finding, so the rule is stricter than testFile: the
// glob spec counts only for the languages of specLanguages.
func cryptoTestFile(file, language string) bool {
	return slices.ContainsFunc(fileindex.DefaultTestPaths, func(g string) bool {
		if g == "spec" && !slices.Contains(specLanguages, language) {
			return false
		}
		return pathglob.Match(g, file)
	})
}
