//go:build cgo

package codeusage

import (
	"strings"

	callgraphv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/code/callgraph/v1"
	"github.com/safedep/code/plugin/callgraph"
)

// condition is a condition of a loaded signature.
type condition = callgraphv1.Signature_LanguageMatcher_SignatureCondition

// signatureMatcher matches the signatures and knows the index of each
// condition, so a match can find its crypto block.
type signatureMatcher struct {
	matcher *callgraph.SignatureMatcher
	blocks  cryptoBlocks
	// conditions maps a condition of a loaded signature to its language
	// key and its index in the conditions of that language. The matcher
	// returns the pointer of the loaded condition.
	// TestExplicitConditionWinsOverAWildcard fails if a new safedep/code
	// copies it.
	conditions map[*condition]choice
}

func newSignatureMatcher(set *signatureSet) (*signatureMatcher, error) {
	m, err := callgraph.NewSignatureMatcher(set.signatures)
	if err != nil {
		return nil, err
	}
	conds := map[*condition]choice{}
	for _, s := range set.signatures {
		for language, l := range s.GetLanguages() {
			for i, c := range l.GetConditions() {
				conds[c] = choice{language: language, index: i, wildcard: strings.HasSuffix(c.GetValue(), "*")}
			}
		}
	}
	return &signatureMatcher{matcher: m, blocks: set.blocks, conditions: conds}, nil
}

// choice is the condition that gives the crypto block of a match: its
// language key and its index in the conditions of that language.
type choice struct {
	language string
	index    int
	wildcard bool
}

// better reports whether c gives the block of a call in place of o. A
// condition with no wildcard wins over a wildcard, as crypto/rsa/GenerateKey
// over crypto/rsa/*. Of two such conditions, the first in the file wins.
func (c choice) better(o choice) bool {
	if c.wildcard != o.wildcard {
		return !c.wildcard
	}
	return c.index < o.index
}

func (s *signatureMatcher) choiceOf(c *condition) choice {
	if ch, ok := s.conditions[c]; ok {
		return ch
	}
	return choice{index: -1, wildcard: strings.HasSuffix(c.GetValue(), "*")}
}

// capture sets the condition and the slot values of a match from the
// crypto block of the chosen condition. A match with no block keeps the
// condition -1 and no slot.
func (s *signatureMatcher) capture(m *Match, ch choice, args []callgraph.CallArgument) {
	m.Condition, m.ConditionLanguage, m.Slots = -1, "", nil
	if ch.index < 0 {
		return
	}
	b, ok := s.blocks.effective(m.Signature.ID, ch.language, ch.index)
	if !ok {
		return
	}
	m.Condition, m.ConditionLanguage = ch.index, ch.language
	m.Slots = captureSlots(b, args)
}

// captureSlots reads the raw values of the arguments that a block names.
// A slot with no known value is left out.
func captureSlots(b cryptoBlock, args []callgraph.CallArgument) map[string][]SlotValue {
	slots := map[string]*slot{slotKeySize: b.KeySize, slotCurve: b.CurveArg, slotHash: b.HashArg, slotMode: b.ModeArg}
	if b.Parse != nil {
		slots[slotParse] = &b.Parse.Slot
	}
	if b.NotSecurity != nil {
		slots[slotNotSecurity] = &b.NotSecurity.Slot
	}
	if b.CA != nil {
		slots[slotCA] = &b.CA.Slot
	}
	if b.Checks != nil {
		for i, c := range *b.Checks {
			slots[argSlot(i)] = &slot{Index: &c.Index}
		}
	}
	var out map[string][]SlotValue
	for name, sl := range slots {
		if sl == nil {
			continue
		}
		vs := sl.read(args)
		if len(vs) == 0 {
			continue
		}
		if out == nil {
			out = map[string][]SlotValue{}
		}
		out[name] = vs
	}
	return out
}

// read returns the values of the argument that the slot names.
func (s slot) read(args []callgraph.CallArgument) []SlotValue {
	var arg callgraph.CallArgument
	var ok bool
	if s.Field != "" {
		arg, ok = callgraph.FindArgument(args, -1, s.Field)
	} else {
		index := -1
		if s.Index != nil {
			index = *s.Index
		}
		arg, ok = callgraph.FindArgument(args, index, s.Keyword)
		if ok && s.Property != "" {
			arg, ok = arg.Property(s.Property)
		}
	}
	if !ok {
		return nil
	}
	out := make([]SlotValue, 0, len(arg.Values))
	for _, v := range arg.Values {
		out = append(out, SlotValue{Text: v.Namespace, Literal: v.Literal})
	}
	return out
}

// functionOf returns the function that holds a call, as Signer.sign, from
// the namespace of the caller. A call at the top level of a file has none.
func functionOf(caller *callgraph.CallGraphNode, file string) string {
	if caller == nil {
		return ""
	}
	rest, ok := strings.CutPrefix(caller.Namespace, file)
	if !ok {
		return ""
	}
	return strings.ReplaceAll(strings.TrimPrefix(rest, "//"), "//", ".")
}
