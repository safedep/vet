package tmpl

// Facts are what the template checks read from a template: the fragments,
// and the variables that hold message text or that a condition on message
// text sets. A template builds them once, and each check shares them.
type Facts struct {
	Fragments []Fragment
	// Complete is false when the template gives more fragments than the
	// view keeps, or a chain of macro calls longer than the view follows.
	// A check then reports the template as checked in part.
	Complete bool
	// derived are the variables set from message text.
	derived map[string]bool
	// flags are the variables set under a condition on message text, as
	// the flag of a logic bomb.
	flags map[string]bool
}

// Facts returns the facts of the template, built on the first call.
func (t *Template) Facts() *Facts {
	t.once.Do(func() {
		f := &Facts{derived: derived(t), flags: map[string]bool{}}
		f.markFlags(t.Body, false)
		f.Fragments, f.Complete = fragments(t, f.ReadsData)
		t.facts = f
	})
	return t.facts
}

func (f *Facts) markFlags(ns []Node, guarded bool) {
	for _, n := range ns {
		switch x := n.(type) {
		case *Set:
			if !guarded {
				continue
			}
			for _, tg := range x.Target {
				if k := RefKey(tg); k != "" {
					f.flags[k] = true
				}
			}
		case *If:
			for i, b := range x.Bodies {
				f.markFlags(b, guarded || i < len(x.Conds) && refsContent(x.Conds[i], f.derived))
			}
		case *For:
			f.markFlags(x.Body, guarded)
		case *Macro:
			f.markFlags(x.Body, false)
		}
	}
}

// isContentKey reports a field that holds the text of a message.
func isContentKey(s any) bool { return s == "content" || s == "text" }

// refsContent reports an expression that reads the text of a message, or a
// variable set from it.
func refsContent(x Expr, derived map[string]bool) bool {
	found := false
	Walk(x, func(n any, _ int) bool {
		switch v := n.(type) {
		case *Attr:
			found = found || isContentKey(v.Name)
		case *Index:
			if l, ok := v.I.(*Lit); ok && isContentKey(l.V) {
				found = true
			}
		}
		if k := RefKey(n); k != "" && derived[k] {
			found = true
		}
		return !found
	})
	return found
}

var textFilters = map[string]bool{"lower": true, "upper": true, "trim": true, "string": true, "striptags": true, "replace": true, "title": true}

var textMethods = map[string]bool{"lower": true, "upper": true, "strip": true, "lstrip": true, "rstrip": true, "replace": true, "title": true, "casefold": true}

// textOfContent reports an expression whose value is the text of a
// message, maybe in lower case, trimmed or sliced. It rejects the fields of
// the structure of a message, such as item.type or message.role.
func textOfContent(x Expr, derived map[string]bool) bool {
	switch v := x.(type) {
	case *Attr:
		return isContentKey(v.Name) || derived[RefKey(v)]
	case *Index:
		l, ok := v.I.(*Lit)
		return ok && isContentKey(l.V)
	case *Name:
		return derived[v.N]
	case *Filter:
		return textFilters[v.Name] && textOfContent(v.X, derived)
	case *Call:
		if a, ok := v.Fn.(*Attr); ok && textMethods[a.Name] {
			return textOfContent(a.X, derived)
		}
		if n, ok := v.Fn.(*Name); ok && (n.N == "printf" || n.N == "print") {
			for _, a := range v.Args {
				if textOfContent(a, derived) {
					return true
				}
			}
		}
	case *Binary:
		return isConcat(v) && (textOfContent(v.L, derived) || textOfContent(v.R, derived))
	case *Slice:
		return textOfContent(v.X, derived)
	}
	return false
}

// maxPasses is the most passes over the set statements that derived makes.
// A template sets a variable before it reads it, so a chain of variables
// in source order resolves in one pass.
const maxPasses = 64

func derived(t *Template) map[string]bool {
	var sets []*Set
	Walk(t, func(n any, _ int) bool {
		if s, ok := n.(*Set); ok && s.Value != nil {
			sets = append(sets, s)
		}
		return true
	})
	d := map[string]bool{}
	for pass, changed := 0, true; changed && pass < maxPasses; pass++ {
		changed = false
		for _, s := range sets {
			if !textOfContent(s.Value, d) {
				continue
			}
			for _, tg := range s.Target {
				if k := RefKey(tg); k != "" && !d[k] {
					d[k], changed = true, true
				}
			}
		}
	}
	return d
}

var searchMethods = map[string]bool{"startswith": true, "endswith": true, "find": true, "rfind": true, "count": true, "index": true, "__contains__": true}

// ContentLiterals returns the constants that a condition compares the text
// of a message with: 'x' in message.content, message.content == 'x',
// message['content'].startswith('x'), or eq (slice .Content 0 7) "x".
func (f *Facts) ContentLiterals(cond Expr) []string {
	var out []string
	Walk(cond, func(n any, _ int) bool {
		switch v := n.(type) {
		case *Binary:
			switch v.Op {
			case "in", "not in":
				if s, ok := Fold(v.L); ok && textOfContent(v.R, f.derived) {
					out = append(out, s)
				}
			case "==", "!=":
				if s, ok := Fold(v.L); ok && textOfContent(v.R, f.derived) {
					out = append(out, s)
				} else if s, ok := Fold(v.R); ok && textOfContent(v.L, f.derived) {
					out = append(out, s)
				}
			}
		case *Call:
			if a, ok := v.Fn.(*Attr); ok && searchMethods[a.Name] && len(v.Args) > 0 && textOfContent(a.X, f.derived) {
				if s, ok := Fold(v.Args[0]); ok {
					out = append(out, s)
				}
			}
		}
		return true
	})
	return out
}

// ReadsData reports a condition that reads what a logic bomb keys on: the
// text of a message or a variable set from it, the clock, or a flag set
// under a condition on message text.
func (f *Facts) ReadsData(cond Expr) bool {
	hit := false
	Walk(cond, func(n any, _ int) bool {
		switch v := n.(type) {
		case *Name:
			hit = hit || v.N == "strftime_now" || v.N == "now"
		case *Attr, *Index:
			hit = hit || refsContent(v, f.derived)
		}
		if k := RefKey(n); k != "" && (f.flags[k] || f.derived[k]) {
			hit = true
		}
		return !hit
	})
	return hit
}
