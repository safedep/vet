package codeusage

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"gopkg.in/yaml.v3"

	cryptonames "github.com/safedep/vet/v2/internal/crypto/names"
)

// cryptoKey is the key of a crypto block in a signature entry. The
// call graph schema has no such field, so readSignatures takes it out of
// the entry before it decodes the entry.
const cryptoKey = "crypto"

// cryptoParsers are the parsers that a crypto block can name.
var cryptoParsers = []string{"jca-transformation", "jca-signature", "jca-mac", "openssl-cipher", "hash-name", "algorithm-name", "forge-cipher"}

// unknownAlgorithm is the algorithm of a block that says that vet does not
// know the algorithm of the call, as for keccak256 or crypto-js SHA3. The
// call stays in the inventory as an asset with no algorithm.
const unknownAlgorithm = "unknown"

// cryptoBlock says what crypto a call of a signature uses. A block at the
// signature level is the default of each condition, and a block of a
// condition overrides its fields.
type cryptoBlock struct {
	Algorithm string `yaml:"algorithm"`
	Operation string `yaml:"operation"`
	// Hash, Mode, Padding and Curve are fixed when the callee fixes them,
	// as mode GCM for cipher.NewGCM.
	Hash    string `yaml:"hash"`
	Mode    string `yaml:"mode"`
	Padding string `yaml:"padding"`
	Curve   string `yaml:"curve"`
	// KeySize, CurveArg, HashArg and ModeArg name the argument that gives
	// the value.
	KeySize  *slot `yaml:"key_size"`
	CurveArg *slot `yaml:"curve_arg"`
	HashArg  *slot `yaml:"hash_arg"`
	ModeArg  *slot `yaml:"mode_arg"`
	// Parse reads the algorithm, the mode or the padding from a string.
	Parse *parseSlot `yaml:"parse"`
	// NotSecurity is the argument value that says "not a security use",
	// as usedforsecurity=False.
	NotSecurity *slotValue `yaml:"not_security"`
	// CA is the argument value that marks the function of the call as one
	// that makes a CA certificate. The call itself gives no asset.
	CA *slotValue `yaml:"ca"`
	// Skip says that the condition gives no asset, as crypto/elliptic/*,
	// which only makes a curve value.
	Skip bool `yaml:"skip"`
	// Descriptor says that the call makes a hash object that another
	// crypto call can take as an argument, as hashes.SHA1() in
	// hmac.HMAC(key, hashes.SHA1()). There the call gives the hash of the
	// other call, and no asset of its own.
	Descriptor bool `yaml:"descriptor"`
	// Checks are the args list of the condition. The signature file sets
	// them in args, not in the block.
	Checks *argChecks `yaml:"-"`
}

// argCheck is one entry of the args list of a condition: the call matches
// when one value of the argument is in Values.
type argCheck struct {
	Index  int
	Values []string
}

type argChecks []argCheck

// argSlot is the slot name of the argument of the args entry i.
func argSlot(i int) string { return "args/" + strconv.Itoa(i) }

// slot names an argument of a call. Index and Keyword read with
// callgraph.FindArgument. Property then reads a property of that
// argument. Field reads a field of a Go composite literal.
type slot struct {
	Index    *int   `yaml:"index"`
	Keyword  string `yaml:"keyword"`
	Property string `yaml:"property"`
	Field    string `yaml:"field"`
}

type parseSlot struct {
	Slot   slot   `yaml:"slot"`
	Parser string `yaml:"parser"`
}

type slotValue struct {
	Slot  slot   `yaml:"slot"`
	Value string `yaml:"value"`
}

// The slot names of Match.Slots.
const (
	slotKeySize     = "key_size"
	slotCurve       = "curve_arg"
	slotHash        = "hash_arg"
	slotMode        = "mode_arg"
	slotParse       = "parse"
	slotNotSecurity = "not_security"
	slotCA          = "ca"
)

// blockKey names one crypto block: the signature level has no language
// and the condition -1.
type blockKey struct {
	id, language string
	condition    int
}

// cryptoBlocks holds the crypto blocks of the signatures.
type cryptoBlocks map[blockKey]cryptoBlock

// effective returns the block of a condition: the signature block with
// the fields of the condition block on top. A signature with no block at
// either level has none.
func (bs cryptoBlocks) effective(id, language string, condition int) (cryptoBlock, bool) {
	sig, okSig := bs[blockKey{id: id, condition: -1}]
	cond, okCond := bs[blockKey{id: id, language: language, condition: condition}]
	if !okSig && !okCond {
		return cryptoBlock{}, false
	}
	return sig.with(cond), true
}

// with returns b with each field that o sets on top.
func (b cryptoBlock) with(o cryptoBlock) cryptoBlock {
	pick := func(dst *string, v string) {
		if v != "" {
			*dst = v
		}
	}
	pick(&b.Algorithm, o.Algorithm)
	pick(&b.Operation, o.Operation)
	pick(&b.Hash, o.Hash)
	pick(&b.Mode, o.Mode)
	pick(&b.Padding, o.Padding)
	pick(&b.Curve, o.Curve)
	b.KeySize = cmpOr(o.KeySize, b.KeySize)
	b.CurveArg = cmpOr(o.CurveArg, b.CurveArg)
	b.HashArg = cmpOr(o.HashArg, b.HashArg)
	b.ModeArg = cmpOr(o.ModeArg, b.ModeArg)
	b.Parse = cmpOr(o.Parse, b.Parse)
	b.NotSecurity = cmpOr(o.NotSecurity, b.NotSecurity)
	b.CA = cmpOr(o.CA, b.CA)
	b.Skip = b.Skip || o.Skip
	b.Descriptor = b.Descriptor || o.Descriptor
	b.Checks = cmpOr(o.Checks, b.Checks)
	return b
}

func cmpOr[T any](a, b *T) *T {
	if a != nil {
		return a
	}
	return b
}

// decodeCryptoBlock decodes a raw block and rejects an unknown field.
func decodeCryptoBlock(raw any) (cryptoBlock, error) {
	b, err := yaml.Marshal(raw)
	if err != nil {
		return cryptoBlock{}, err
	}
	var out cryptoBlock
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&out); err != nil {
		return cryptoBlock{}, fmt.Errorf("crypto block: %w", err)
	}
	return out, out.validate()
}

// validate checks the fields that one block sets.
func (b cryptoBlock) validate() error {
	if b.Skip && (b != cryptoBlock{Skip: true}) {
		return errors.New("crypto block: skip holds no other field")
	}
	checks := []struct {
		kind, value string
		known       func(string) (string, bool)
	}{
		{"algorithm", b.Algorithm, cryptonames.Algorithm},
		{"hash", b.Hash, cryptonames.Hash},
		{"mode", b.Mode, cryptonames.Mode},
		{"padding", b.Padding, cryptonames.Padding},
		{"curve", b.Curve, cryptonames.Curve},
	}
	for _, n := range checks {
		if n.kind == "algorithm" && n.value == unknownAlgorithm {
			continue
		}
		if got, ok := n.known(n.value); n.value != "" && (!ok || got != n.value) {
			return fmt.Errorf("crypto block: the %s %q is not a canonical name", n.kind, n.value)
		}
	}
	if b.Operation != "" && !cryptonames.IsOperation(b.Operation) {
		return fmt.Errorf("crypto block: the operation %q is not one of %v", b.Operation, cryptonames.Operations())
	}
	if b.Parse != nil && !slices.Contains(cryptoParsers, b.Parse.Parser) {
		return fmt.Errorf("crypto block: the parser %q is not one of %v", b.Parse.Parser, cryptoParsers)
	}
	for _, sv := range []*slotValue{b.NotSecurity, b.CA} {
		if sv != nil && sv.Value == "" {
			return errors.New("crypto block: not_security and ca need a value")
		}
	}
	slots := []*slot{b.KeySize, b.CurveArg, b.HashArg, b.ModeArg}
	if b.Parse != nil {
		slots = append(slots, &b.Parse.Slot)
	}
	if b.NotSecurity != nil {
		slots = append(slots, &b.NotSecurity.Slot)
	}
	if b.CA != nil {
		slots = append(slots, &b.CA.Slot)
	}
	for _, s := range slots {
		if s != nil {
			if err := s.validate(); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s slot) validate() error {
	switch {
	case s.Index != nil && *s.Index < 0:
		return fmt.Errorf("crypto block: the slot index %d is below 0", *s.Index)
	case s.Field != "" && (s.Index != nil || s.Keyword != "" || s.Property != ""):
		return errors.New("crypto block: a field slot names no index, keyword or property")
	case s.Field == "" && s.Index == nil && s.Keyword == "":
		return errors.New("crypto block: a slot needs an index, a keyword or a field")
	}
	return nil
}

// validateEffective checks the block that a condition gets: it gives an
// asset, so it names an algorithm or a parser, unless it is a skip or a
// CA marker.
func (b cryptoBlock) validateEffective() error {
	if b.Skip || b.CA != nil || b.Algorithm != "" || b.Parse != nil {
		return nil
	}
	return errors.New("crypto block: a condition with a crypto block needs an algorithm or a parser")
}

// checksParsedArgs rejects a block with a parser and a default algorithm
// on a condition that does not check the parse slot with an args list.
// With the check, the call matches only for the strings of the algorithm,
// so a string that the parser cannot read never gets the default.
func (b cryptoBlock) checksParsedArgs(raw any) error {
	if b.Parse == nil || b.Algorithm == "" || b.Algorithm == unknownAlgorithm {
		return nil
	}
	cm, _ := raw.(map[string]any)
	args, _ := cm["args"].([]any)
	for _, a := range args {
		am, _ := a.(map[string]any)
		if i, ok := am["index"].(int); ok && b.Parse.Slot.Index != nil && i == *b.Parse.Slot.Index {
			return nil
		}
	}
	return errors.New("crypto block: a parser with a default algorithm needs an args check of the parse slot")
}

// takeCryptoBlocks takes the crypto keys out of a raw signature entry and
// returns its blocks. The entry then decodes as a call graph signature.
func takeCryptoBlocks(raw map[string]any, blocks cryptoBlocks) error {
	id, _ := raw["id"].(string)
	languages, _ := raw["languages"].(map[string]any)
	sigRaw, hasSig := raw[cryptoKey]
	delete(raw, cryptoKey)
	var sig cryptoBlock
	if hasSig {
		b, err := decodeCryptoBlock(sigRaw)
		if err != nil {
			return fmt.Errorf("signature %s: %w", id, err)
		}
		sig = b
		blocks[blockKey{id: id, condition: -1}] = b
	}
	found := hasSig
	for lang, l := range languages {
		lm, _ := l.(map[string]any)
		conds, _ := lm["conditions"].([]any)
		for i, c := range conds {
			cm, _ := c.(map[string]any)
			condRaw, ok := cm[cryptoKey]
			if !ok {
				continue
			}
			delete(cm, cryptoKey)
			b, err := decodeCryptoBlock(condRaw)
			if err != nil {
				return fmt.Errorf("signature %s, %s condition %d: %w", id, lang, i, err)
			}
			found = true
			blocks[blockKey{id: id, language: lang, condition: i}] = b
		}
	}
	if !found {
		return nil
	}
	for lang, l := range languages {
		lm, _ := l.(map[string]any)
		conds, _ := lm["conditions"].([]any)
		for i, c := range conds {
			cond, ok := blocks[blockKey{id: id, language: lang, condition: i}]
			if !ok && !hasSig {
				continue
			}
			eff := sig.with(cond)
			if err := errors.Join(eff.validateEffective(), eff.checksParsedArgs(c)); err != nil {
				return fmt.Errorf("signature %s, %s condition %d: %w", id, lang, i, err)
			}
			if checks := argsOf(c); len(checks) > 0 {
				cond.Checks = &checks
				blocks[blockKey{id: id, language: lang, condition: i}] = cond
			}
		}
	}
	return nil
}

// argsOf reads the args list of a raw condition. vet keeps the default
// algorithm of a block only when the argument of each entry holds one
// literal of its values. The matcher of safedep/code takes a call when any
// value of the argument is in the list, so a variable with two names
// matches the signature of each name.
func argsOf(raw any) argChecks {
	cm, _ := raw.(map[string]any)
	args, _ := cm["args"].([]any)
	var out argChecks
	for _, a := range args {
		am, _ := a.(map[string]any)
		index, ok := am["index"].(int)
		values, _ := am["values"].([]any)
		if !ok || len(values) == 0 {
			continue
		}
		c := argCheck{Index: index}
		for _, v := range values {
			if s, ok := v.(string); ok {
				c.Values = append(c.Values, s)
			}
		}
		out = append(out, c)
	}
	return out
}
