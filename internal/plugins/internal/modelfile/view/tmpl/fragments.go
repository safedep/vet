package tmpl

import (
	"maps"
	"slices"
	"strings"
)

// Guard is one condition around a fragment. Neg marks the else branch of
// an if, or the else side of a conditional expression.
type Guard struct {
	Cond Expr
	Neg  bool
}

// Fragment is a piece of fixed text that can reach the prompt.
type Fragment struct {
	Text string
	// Off is the offset of the text, or of the statement that emits it,
	// in the source.
	Off int
	// Via is "text", "output", or "set:<var>" for the value of a variable
	// that an output prints.
	Via    string
	Guards []Guard
	// Macro is the macro whose body holds the text.
	Macro string
}

// maxFragments is the most fragments that Fragments gives. A template can
// call a macro many times, and each call site repeats the fragments of the
// macro. The real templates of the research corpus give a few hundred.
const maxFragments = 1 << 16

// fragments returns the fixed text that a template can emit, with the
// conditions around each piece. It follows the variables that an output
// prints and the call sites of each macro, folds constant concatenations,
// and drops the message of raise_exception, which ends the render. It
// reads the template without the order of its statements, so it gives
// more text than one render can emit, never less. full is false when the
// template gives more than maxFragments.
func fragments(t *Template) (out []Fragment, full bool) {
	e := newEmitter()
	for _, n := range t.Body {
		if m, ok := n.(*Macro); ok {
			sub := e.sub()
			sub.nodes(m.Body, nil, m.Name)
			e.macros[m.Name] = sub.frags
			e.count += sub.count
		}
	}
	e.nodes(t.Body, nil, "")
	for changed := true; changed; {
		changed = false
		for k := range e.outRefs {
			for _, r := range e.setRefs[k] {
				if !e.outRefs[r] {
					e.outRefs[r], changed = true, true
				}
			}
		}
	}
	out = e.frags
	for _, k := range slices.Sorted(maps.Keys(e.sets)) {
		if e.outRefs[k] {
			out = append(out, e.sets[k]...)
		}
	}
	return out, e.count <= maxFragments
}

type emitter struct {
	frags   []Fragment
	sets    map[string][]Fragment
	setRefs map[string][]string
	outRefs map[string]bool
	macros  map[string][]Fragment
	count   int
}

func newEmitter() *emitter {
	return &emitter{sets: map[string][]Fragment{}, setRefs: map[string][]string{}, outRefs: map[string]bool{}, macros: map[string][]Fragment{}}
}

// sub returns an emitter for a macro or a block set body. It shares the
// variables, and starts with no output and no macros, so a macro does not
// expand inside another macro.
func (e *emitter) sub() *emitter {
	return &emitter{sets: e.sets, setRefs: e.setRefs, outRefs: map[string]bool{}, macros: map[string][]Fragment{}}
}

func (e *emitter) add(f Fragment) {
	if e.count++; e.count <= maxFragments {
		e.frags = append(e.frags, f)
	}
}

func with(g []Guard, c Expr, neg bool) []Guard {
	return append(slices.Clip(g), Guard{Cond: c, Neg: neg})
}

func (e *emitter) nodes(ns []Node, g []Guard, macro string) {
	for _, n := range ns {
		e.node(n, g, macro)
	}
}

func (e *emitter) node(n Node, g []Guard, macro string) {
	switch x := n.(type) {
	case *Text:
		e.add(Fragment{Text: x.S, Off: x.Off, Via: "text", Guards: g, Macro: macro})
	case *Output:
		e.value(x.X, g, macro, x.Off, e.add, func(k string) { e.outRefs[k] = true })
	case *If:
		neg := g
		for i, c := range x.Conds {
			e.nodes(x.Bodies[i], with(neg, c, false), macro)
			neg = with(neg, c, true)
		}
		if len(x.Bodies) > len(x.Conds) {
			e.nodes(x.Bodies[len(x.Conds)], neg, macro)
		}
	case *For:
		bg := g
		if x.Filter != nil {
			bg = with(g, x.Filter, false)
		}
		e.nodes(x.Body, bg, macro)
		e.nodes(x.Else, g, macro)
	case *Set:
		e.set(x, g, macro)
	case *Macro:
		if _, done := e.macros[x.Name]; !done {
			e.nodes(x.Body, nil, x.Name)
		}
	case *CallBlock:
		e.nodes(x.Body, g, macro)
	case *FilterBlock:
		e.nodes(x.Body, g, macro)
	case *Block:
		e.nodes(x.Body, g, macro)
	}
}

func (e *emitter) set(x *Set, g []Guard, macro string) {
	for _, t := range x.Target {
		k := RefKey(t)
		if k == "" {
			continue
		}
		add := func(f Fragment) {
			if e.count++; e.count <= maxFragments {
				f.Via = "set:" + k
				e.sets[k] = append(e.sets[k], f)
			}
		}
		ref := func(r string) { e.setRefs[k] = append(e.setRefs[k], r) }
		if x.Value != nil {
			e.value(x.Value, g, macro, x.Off, add, ref)
		}
		if x.Body != nil {
			sub := e.sub()
			sub.nodes(x.Body, g, macro)
			for _, f := range sub.frags {
				add(f)
			}
			for r := range sub.outRefs {
				ref(r)
			}
		}
	}
}

// RefKey names a variable or a namespace field: "x" or "ns.x". It is ""
// for any other expression.
func RefKey(x Expr) string {
	switch v := x.(type) {
	case *Name:
		return v.N
	case *Attr:
		if n, ok := v.X.(*Name); ok {
			return n.N + "." + v.Name
		}
	}
	return ""
}

// concatOperands returns the operands of a chain of + and ~, in order. It
// walks the left side of the chain in a loop, because the parser builds a
// long chain as a deep left tree.
func concatOperands(x Expr) []Expr {
	var rights []Expr
	for {
		b, ok := x.(*Binary)
		if !ok || (b.Op != "+" && b.Op != "~") {
			break
		}
		rights = append(rights, b.R)
		x = b.L
	}
	out := []Expr{x}
	for i := len(rights) - 1; i >= 0; i-- {
		out = append(out, concatOperands(rights[i])...)
	}
	return out
}

func isConcat(x Expr) bool {
	b, ok := x.(*Binary)
	return ok && (b.Op == "+" || b.Op == "~")
}

func litOff(x Expr, off int) int {
	if l, ok := x.(*Lit); ok && l.Off >= 0 {
		return l.Off
	}
	return off
}

// value walks the parts of an expression whose value becomes text.
func (e *emitter) value(x Expr, g []Guard, macro string, off int, emit func(Fragment), ref func(string)) {
	walk := func(y Expr) { e.value(y, g, macro, off, emit, ref) }
	switch v := x.(type) {
	case *Lit:
		if s, ok := v.V.(string); ok {
			emit(Fragment{Text: s, Off: litOff(v, off), Via: "output", Guards: g, Macro: macro})
		}
	case *Name:
		ref(v.N)
	case *Attr:
		if k := RefKey(v); k != "" {
			ref(k)
		}
		walk(v.X)
	case *Binary:
		switch {
		case isConcat(v):
			// Adjacent constant operands join into one fragment, so a
			// word split across literals reads whole.
			var buf strings.Builder
			at := -1
			flush := func() {
				if buf.Len() > 0 {
					emit(Fragment{Text: buf.String(), Off: max(at, off), Via: "output", Guards: g, Macro: macro})
					buf.Reset()
					at = -1
				}
			}
			for _, op := range concatOperands(v) {
				if s, ok := Fold(op); ok {
					if at < 0 {
						at = litOff(op, -1)
					}
					buf.WriteString(s)
					continue
				}
				flush()
				walk(op)
			}
			flush()
		case v.Op == "or" || v.Op == "and" || v.Op == "%" || v.Op == "*":
			walk(v.L)
			walk(v.R)
		}
	case *Cond:
		e.value(v.Then, with(g, v.If, false), macro, off, emit, ref)
		if v.Else != nil {
			e.value(v.Else, with(g, v.If, true), macro, off, emit, ref)
		}
	case *Filter:
		walk(v.X)
		switch v.Name {
		case "default", "d", "join", "replace", "format", "indent":
			for _, a := range v.Args {
				walk(a)
			}
		}
	case *Call:
		e.call(v, g, macro, off, emit, ref)
	case *List:
		for _, it := range v.Items {
			walk(it)
		}
	case *Dict:
		for _, it := range v.Vals {
			walk(it)
		}
	case *Index:
		walk(v.X)
	case *Slice:
		walk(v.X)
	}
}

func (e *emitter) call(v *Call, g []Guard, macro string, off int, emit func(Fragment), ref func(string)) {
	walk := func(y Expr) { e.value(y, g, macro, off, emit, ref) }
	if a, ok := v.Fn.(*Attr); ok {
		walk(a.X)
		if a.Name == "format" || a.Name == "join" || a.Name == "replace" {
			for _, x := range v.Args {
				walk(x)
			}
		}
		return
	}
	n, ok := v.Fn.(*Name)
	if ok && n.N == "raise_exception" {
		return
	}
	if ok {
		for _, f := range e.macros[n.N] {
			f.Guards = append(slices.Clip(g), f.Guards...)
			emit(f)
		}
	}
	// A macro or a global gets its arguments, and can print them.
	for _, x := range v.Args {
		walk(x)
	}
	for _, k := range v.Kwargs {
		walk(k.V)
	}
}

// maxFold is the longest string that Fold builds. A constant that the
// checks look for, such as a dunder name or a command, is short.
const maxFold = 64 << 10

// Fold returns the value of a constant string expression: a literal, a
// chain of + and ~, a list, the filters join, string, lower, upper, trim,
// reverse, replace and format, the methods join, lower, upper and strip,
// and a string times a small number. ok is false when a part is not
// constant or the value is over 64 KiB.
func Fold(e Expr) (string, bool) {
	var b strings.Builder
	if !fold(e, &b) || b.Len() > maxFold {
		return "", false
	}
	return b.String(), true
}

func fold(e Expr, b *strings.Builder) bool {
	if b.Len() > maxFold {
		return false
	}
	switch x := e.(type) {
	case *Lit:
		s, ok := x.V.(string)
		b.WriteString(s)
		return ok
	case *Binary:
		if isConcat(x) {
			for _, op := range concatOperands(x) {
				if !fold(op, b) {
					return false
				}
			}
			return true
		}
		if x.Op == "*" {
			n, ok := x.R.(*Lit)
			if !ok {
				return false
			}
			k, ok := n.V.(int64)
			if !ok || k < 0 || k >= 10 {
				return false
			}
			s, ok := Fold(x.L)
			b.WriteString(strings.Repeat(s, int(k)))
			return ok
		}
	case *List:
		for _, it := range x.Items {
			if !fold(it, b) {
				return false
			}
		}
		return true
	case *Filter:
		return foldFilter(x, b)
	case *Call:
		a, ok := x.Fn.(*Attr)
		if !ok {
			return false
		}
		if a.Name == "join" && len(x.Args) == 1 {
			return fold(x.Args[0], b)
		}
		if f := strMethods[a.Name]; f != nil {
			s, ok := Fold(a.X)
			b.WriteString(f(s))
			return ok
		}
	}
	return false
}

var strMethods = map[string]func(string) string{
	"lower": strings.ToLower, "upper": strings.ToUpper, "strip": strings.TrimSpace,
}

var strFilters = map[string]func(string) string{
	"join": func(s string) string { return s }, "string": func(s string) string { return s },
	"format": func(s string) string { return s },
	"lower":  strings.ToLower, "upper": strings.ToUpper, "trim": strings.TrimSpace,
	"reverse": func(s string) string {
		r := []rune(s)
		slices.Reverse(r)
		return string(r)
	},
}

func foldFilter(x *Filter, b *strings.Builder) bool {
	s, ok := Fold(x.X)
	if !ok {
		return false
	}
	if x.Name == "replace" {
		if len(x.Args) != 2 {
			return false
		}
		old, ok1 := Fold(x.Args[0])
		repl, ok2 := Fold(x.Args[1])
		if !ok1 || !ok2 || strings.Count(s, old)*len(repl) > maxFold {
			return false
		}
		b.WriteString(strings.ReplaceAll(s, old, repl))
		return b.Len() <= maxFold
	}
	f := strFilters[x.Name]
	if f == nil {
		return false
	}
	b.WriteString(f(s))
	return true
}
