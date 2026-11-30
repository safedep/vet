package tmpl

import (
	"slices"
	"strconv"
	"strings"
)

// maxFold is the longest string that Fold builds. A constant that the
// checks look for, such as a dunder name or a command, is short.
const maxFold = 64 << 10

// maxRepeat is the largest count of "s" * n that Fold builds. A real
// template repeats a separator a few times. A larger count only pads.
const maxRepeat = 10

// Fold returns the value of a constant string expression: a literal, a
// chain of + and ~, a list, the filters join, string, lower, upper, trim,
// reverse, replace and format, the methods join, lower, upper, strip and
// format, the % operator, the printf of a Go template, and a string times
// a small number. ok is false when a part is not constant or the value is
// over 64 KiB.
func Fold(e Expr) (string, bool) {
	var b strings.Builder
	if !fold(e, &b) || b.Len() > maxFold {
		return "", false
	}
	return b.String(), true
}

// fits reports whether n more bytes keep b within maxFold. Each fold
// step calls it before it builds a string, so a step never allocates more
// than maxFold: a join or a repeat of strings that each fit can give a
// string of gigabytes.
func fits(b *strings.Builder, n int) bool {
	return n >= 0 && n <= maxFold-b.Len()
}

// write writes s to b when it fits.
func write(b *strings.Builder, s string) bool {
	if !fits(b, len(s)) {
		return false
	}
	b.WriteString(s)
	return true
}

func fold(e Expr, b *strings.Builder) bool {
	if b.Len() > maxFold {
		return false
	}
	switch x := e.(type) {
	case *Lit:
		s, ok := x.V.(string)
		return ok && write(b, s)
	case *Binary:
		return foldBinary(x, b)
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
		return foldCall(x, b)
	}
	return false
}

func foldBinary(x *Binary, b *strings.Builder) bool {
	switch {
	case isConcat(x):
		for _, op := range concatOperands(x) {
			if !fold(op, b) {
				return false
			}
		}
		return true
	case x.Op == "*":
		n, ok := x.R.(*Lit)
		if !ok {
			return false
		}
		k, ok := n.V.(int64)
		if !ok || k < 0 || k >= maxRepeat {
			return false
		}
		s, ok := Fold(x.L)
		if !ok || !fits(b, len(s)*int(k)) {
			return false
		}
		b.WriteString(strings.Repeat(s, int(k)))
		return true
	case x.Op == "%":
		s, ok := Fold(x.L)
		if !ok {
			return false
		}
		args := []Expr{x.R}
		if l, isList := x.R.(*List); isList && l.Tuple {
			args = l.Items
		}
		return writeFormatted(b, s, args)
	}
	return false
}

func foldCall(x *Call, b *strings.Builder) bool {
	if n, ok := x.Fn.(*Name); ok && n.N == "printf" && len(x.Args) > 0 {
		s, ok := Fold(x.Args[0])
		return ok && writeFormatted(b, s, x.Args[1:])
	}
	a, ok := x.Fn.(*Attr)
	if !ok {
		return false
	}
	s, ok := Fold(a.X)
	if !ok {
		return false
	}
	switch {
	case a.Name == "join" && len(x.Args) == 1:
		return writeJoin(b, x.Args[0], s)
	case a.Name == "format":
		return braceFormat(b, s, x.Args, x.Kwargs)
	case strMethods[a.Name] != nil:
		return write(b, strMethods[a.Name](s))
	}
	return false
}

var strMethods = map[string]func(string) string{
	"lower": strings.ToLower, "upper": strings.ToUpper, "strip": strings.TrimSpace,
}

var strFilters = map[string]func(string) string{
	"string": func(s string) string { return s },
	"lower":  strings.ToLower, "upper": strings.ToUpper, "trim": strings.TrimSpace,
	"reverse": func(s string) string {
		r := []rune(s)
		slices.Reverse(r)
		return string(r)
	},
}

func foldFilter(x *Filter, b *strings.Builder) bool {
	switch x.Name {
	case "join":
		sep := ""
		if len(x.Args) > 0 {
			var ok bool
			if sep, ok = Fold(x.Args[0]); !ok {
				return false
			}
		}
		return writeJoin(b, x.X, sep)
	case "format":
		s, ok := Fold(x.X)
		return ok && writeFormatted(b, s, x.Args)
	case "replace":
		s, ok := Fold(x.X)
		if !ok || len(x.Args) != 2 {
			return false
		}
		old, ok1 := Fold(x.Args[0])
		repl, ok2 := Fold(x.Args[1])
		if !ok1 || !ok2 {
			return false
		}
		n := strings.Count(s, old)
		if len(repl) > len(old) && n > (maxFold-len(s))/(len(repl)-len(old)) {
			return false
		}
		if !fits(b, len(s)+n*(len(repl)-len(old))) {
			return false
		}
		b.WriteString(strings.ReplaceAll(s, old, repl))
		return true
	}
	f := strFilters[x.Name]
	if f == nil {
		return false
	}
	s, ok := Fold(x.X)
	return ok && write(b, f(s))
}

// writeJoin writes the items of e joined with sep. It sums the length of
// the result before it joins, so a long separator between many items
// fails without an allocation of the result.
func writeJoin(b *strings.Builder, e Expr, sep string) bool {
	items, ok := foldItems(e)
	if !ok {
		return false
	}
	n := -len(sep)
	for _, it := range items {
		n += len(it) + len(sep)
		if !fits(b, n) {
			return false
		}
	}
	b.WriteString(strings.Join(items, sep))
	return true
}

// foldItems returns the constant items of a list, or the characters of a
// constant string, which join reads one at a time. The items together hold
// at most maxFold bytes.
func foldItems(e Expr) ([]string, bool) {
	if l, ok := e.(*List); ok {
		out := make([]string, 0, len(l.Items))
		n := 0
		for _, it := range l.Items {
			s, ok := constText(it)
			if n += len(s); !ok || n > maxFold {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	s, ok := Fold(e)
	if !ok {
		return nil, false
	}
	return strings.Split(s, ""), true
}

// constText returns the text of a constant string or integer, as str()
// gives it.
func constText(e Expr) (string, bool) {
	if l, ok := e.(*Lit); ok {
		if n, ok := l.V.(int64); ok {
			return strconv.FormatInt(n, 10), true
		}
	}
	return Fold(e)
}

// writeFormatted writes s with each %s, %d, %i and %v verb replaced by the
// next argument, as the % operator of Python, the format filter of Jinja
// and the printf of Go give it. ok is false for another verb or an
// argument that is not constant.
func writeFormatted(b *strings.Builder, s string, args []Expr) bool {
	for {
		i := strings.IndexByte(s, '%')
		if i < 0 || i == len(s)-1 {
			return write(b, s)
		}
		if !write(b, s[:i]) {
			return false
		}
		verb := s[i+1]
		s = s[i+2:]
		if verb == '%' {
			if !write(b, "%") {
				return false
			}
			continue
		}
		if !strings.ContainsRune("sdiv", rune(verb)) || len(args) == 0 {
			return false
		}
		t, ok := constText(args[0])
		if !ok || !write(b, t) {
			return false
		}
		args = args[1:]
	}
}

// braceFormat writes s with each {}, {0} and {name} field replaced, as
// str.format gives it. ok is false for a field with a conversion or a
// format spec, or an argument that is not constant.
func braceFormat(b *strings.Builder, s string, args []Expr, kwargs []KW) bool {
	next := 0
	for len(s) > 0 {
		i := strings.IndexAny(s, "{}")
		if i < 0 {
			return write(b, s)
		}
		if !write(b, s[:i]) {
			return false
		}
		if i+1 < len(s) && s[i+1] == s[i] {
			if !write(b, s[i:i+1]) {
				return false
			}
			s = s[i+2:]
			continue
		}
		end := strings.IndexByte(s[i:], '}')
		if s[i] == '}' || end < 0 {
			return false
		}
		field := s[i+1 : i+end]
		s = s[i+end+1:]
		arg, ok := formatArg(field, &next, args, kwargs)
		if !ok {
			return false
		}
		t, ok := constText(arg)
		if !ok || !write(b, t) {
			return false
		}
	}
	return true
}

func formatArg(field string, next *int, args []Expr, kwargs []KW) (Expr, bool) {
	if field == "" {
		*next++
		if *next > len(args) {
			return nil, false
		}
		return args[*next-1], true
	}
	if n, err := strconv.Atoi(field); err == nil {
		if n < 0 || n >= len(args) {
			return nil, false
		}
		return args[n], true
	}
	for _, k := range kwargs {
		if k.K == field {
			return k.V, true
		}
	}
	return nil, false
}
