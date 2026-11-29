package tmpl

import (
	"fmt"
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
// more text than one render can emit, never less. A variable that an
// output prints gives the text of its set with the conditions of the set
// and of the output, so a trigger around the output stays on the text.
// full is false when the template gives more than maxFragments.
func fragments(t *Template) (out []Fragment, full bool) {
	e := newEmitter()
	for _, n := range t.Body {
		if m, ok := n.(*Macro); ok {
			sub := e.sub()
			sub.nodes(m.Body, nil, m.Name)
			e.macros[m.Name] = macroBody{frags: sub.frags, refs: sub.outRefs}
			e.count += sub.count
		}
	}
	e.nodes(t.Body, nil, "")
	full = e.follow()
	out = e.frags
emit:
	for _, k := range slices.Sorted(maps.Keys(e.sets)) {
		for i, g := range e.outRefs[k].all() {
			for _, f := range e.sets[k] {
				// The set counted the first copy of each fragment.
				if i > 0 {
					if e.count++; e.count > maxFragments {
						break emit
					}
				}
				f.Guards = join(g, f.Guards)
				out = append(out, f)
			}
		}
	}
	return out, full && e.count <= maxFragments
}

// follow gives each variable that a set reads from a printed variable the
// conditions of each output site, with the conditions of the read. It
// returns false when the variables have more than maxFragments output
// sites in all.
func (e *emitter) follow() bool {
	type site struct {
		k string
		g []Guard
	}
	var queue []site
	for _, k := range slices.Sorted(maps.Keys(e.outRefs)) {
		for _, g := range e.outRefs[k].all() {
			queue = append(queue, site{k, g})
		}
	}
	for n := len(queue); len(queue) > 0; queue = queue[1:] {
		s := queue[0]
		for _, r := range e.setRefs[s.k] {
			// A set such as content = content ~ x adds no condition to the
			// text of the other sets of content, because the output prints
			// that text too. Without the skip, each such set adds its
			// guards again, and a common template gives more than
			// maxFragments.
			if r.k == s.k {
				continue
			}
			g := join(s.g, r.guards)
			if !e.out(r.k, g) {
				continue
			}
			if n++; n > maxFragments {
				return false
			}
			queue = append(queue, site{r.k, g})
		}
	}
	return true
}

// guardSets are the distinct guard lists of the output sites of one
// variable, in the order that the emitter finds them.
type guardSets struct {
	lists [][]Guard
	seen  map[string]bool
}

func (s *guardSets) all() [][]Guard {
	if s == nil {
		return nil
	}
	return s.lists
}

// add adds g when no list of s has the same conditions in the same order.
// Two guards are the same when they hold one condition node.
func (s *guardSets) add(g []Guard) bool {
	var b strings.Builder
	for _, x := range g {
		fmt.Fprintf(&b, "%p %t,", x.Cond, x.Neg)
	}
	if s.seen[b.String()] {
		return false
	}
	s.seen[b.String()] = true
	s.lists = append(s.lists, g)
	return true
}

// join returns the guards of a and then each guard of b that a does not
// hold. A guard twice in a list adds no condition. Without the check, a
// cycle of sets grows a list without end.
func join(a, b []Guard) []Guard {
	out := slices.Clip(a)
	for _, x := range b {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// setRef is a variable that a set reads, with the conditions of the read.
type setRef struct {
	k      string
	guards []Guard
}

// macroBody is what the body of a macro emits: its fragments, and the
// variables that its outputs print.
type macroBody struct {
	frags []Fragment
	refs  map[string]*guardSets
}

type emitter struct {
	frags   []Fragment
	sets    map[string][]Fragment
	setRefs map[string][]setRef
	outRefs map[string]*guardSets
	macros  map[string]macroBody
	count   int
}

func newEmitter() *emitter {
	return &emitter{sets: map[string][]Fragment{}, setRefs: map[string][]setRef{}, outRefs: map[string]*guardSets{}, macros: map[string]macroBody{}}
}

// sub returns an emitter for a macro or a block set body. It shares the
// variables, and starts with no output and no macros, so a macro does not
// expand inside another macro.
func (e *emitter) sub() *emitter {
	return &emitter{sets: e.sets, setRefs: e.setRefs, outRefs: map[string]*guardSets{}, macros: map[string]macroBody{}}
}

// out records an output site of the variable k under the guards g. It
// reports whether the site is new.
func (e *emitter) out(k string, g []Guard) bool {
	s := e.outRefs[k]
	if s == nil {
		s = &guardSets{seen: map[string]bool{}}
		e.outRefs[k] = s
	}
	return s.add(g)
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
		e.value(x.X, g, macro, x.Off, e.add, func(k string, rg []Guard) { e.out(k, rg) })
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
		read := func(r string, rg []Guard) { e.setRefs[k] = append(e.setRefs[k], setRef{r, rg}) }
		if x.Value != nil {
			e.value(x.Value, g, macro, x.Off, add, read)
		}
		if x.Body != nil {
			sub := e.sub()
			sub.nodes(x.Body, g, macro)
			for _, f := range sub.frags {
				add(f)
			}
			for _, r := range slices.Sorted(maps.Keys(sub.outRefs)) {
				for _, rg := range sub.outRefs[r].all() {
					read(r, rg)
				}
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

// IsBuilt reports an expression that builds a string from other values: a
// filter, a call, or an operator other than a concatenation. Fold gives
// its value when its inputs are constant. A list is not one: the renderer
// prints a list as a list, not as the join of its items.
func IsBuilt(x Expr) bool {
	switch v := x.(type) {
	case *Filter, *Call:
		return true
	case *Binary:
		return !isConcat(v)
	}
	return false
}

// FirstLitOff returns the source offset of the first string literal in x,
// or off when x holds none with an offset.
func FirstLitOff(x Expr, off int) int {
	found := -1
	Walk(x, func(n any, _ int) bool {
		if l, ok := n.(*Lit); ok && found < 0 && l.Off >= 0 {
			if _, isStr := l.V.(string); isStr {
				found = l.Off
			}
		}
		return found < 0
	})
	if found < 0 {
		return off
	}
	return found
}

// value walks the parts of an expression whose value becomes text. An
// expression that Fold computes gives its value, not the literals that it
// starts from: the renderer prints "https://" for "httpX//"|replace("X",
// "://"), and the rules must read what the renderer prints.
func (e *emitter) value(x Expr, g []Guard, macro string, off int, emit func(Fragment), ref func(string, []Guard)) {
	if IsBuilt(x) {
		if s, ok := Fold(x); ok {
			emit(Fragment{Text: s, Off: FirstLitOff(x, off), Via: "output", Guards: g, Macro: macro})
			return
		}
	}
	walk := func(y Expr) { e.value(y, g, macro, off, emit, ref) }
	switch v := x.(type) {
	case *Lit:
		if s, ok := v.V.(string); ok {
			emit(Fragment{Text: s, Off: litOff(v, off), Via: "output", Guards: g, Macro: macro})
		}
	case *Name:
		ref(v.N, g)
	case *Attr:
		if k := RefKey(v); k != "" {
			ref(k, g)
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

func (e *emitter) call(v *Call, g []Guard, macro string, off int, emit func(Fragment), ref func(string, []Guard)) {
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
		m := e.macros[n.N]
		for _, f := range m.frags {
			f.Guards = append(slices.Clip(g), f.Guards...)
			emit(f)
		}
		for _, k := range slices.Sorted(maps.Keys(m.refs)) {
			for _, mg := range m.refs[k].all() {
				ref(k, join(g, mg))
			}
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
