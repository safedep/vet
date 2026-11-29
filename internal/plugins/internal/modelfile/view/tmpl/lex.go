package tmpl

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type tokKind int

const (
	tEOF tokKind = iota
	tName
	tStr
	tInt
	tFloat
	tOp
)

type token struct {
	k tokKind
	// s is a name, an operator, or the decoded value of a string.
	s   string
	n   int64
	f   float64
	off int
}

var ops2 = []string{"**", "//", "==", "!=", "<=", ">="}

func isLetter(c byte) bool { return c == '_' || c < utf8.RuneSelf && unicode.IsLetter(rune(c)) }

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// lexExpr splits the inside of a tag into tokens. base is the offset of
// src in the template.
func lexExpr(src string, base int) ([]token, error) {
	var toks []token
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '\'' || c == '"':
			s, n, err := lexString(src[i:], base+i)
			if err != nil {
				return nil, err
			}
			toks = append(toks, token{k: tStr, s: s, off: base + i})
			i += n
		case isDigit(c):
			t, n, err := lexNumber(src[i:], base+i)
			if err != nil {
				return nil, err
			}
			toks = append(toks, t)
			i += n
		case isLetter(c):
			j := i
			for j < len(src) && (isLetter(src[j]) || isDigit(src[j])) {
				j++
			}
			toks = append(toks, token{k: tName, s: src[i:j], off: base + i})
			i = j
		default:
			op := ""
			for _, o := range ops2 {
				if strings.HasPrefix(src[i:], o) {
					op = o
					break
				}
			}
			if op == "" {
				if !strings.ContainsRune("+-*/%~|.,:()[]{}=<>!", rune(c)) {
					r, _ := utf8.DecodeRuneInString(src[i:])
					return nil, errAt(base+i, "unexpected character %q", r)
				}
				op = string(c)
			}
			toks = append(toks, token{k: tOp, s: op, off: base + i})
			i += len(op)
		}
	}
	return append(toks, token{k: tEOF, off: base + len(src)}), nil
}

func lexNumber(src string, off int) (token, int, error) {
	j, float := 0, false
	for j < len(src) {
		c := src[j]
		switch {
		case isDigit(c) || c == '_':
		case c == '.' && !float && j+1 < len(src) && isDigit(src[j+1]):
			float = true
		case c == 'e' || c == 'E':
			float = true
		default:
			return number(src[:j], float, off)
		}
		j++
	}
	return number(src, float, off)
}

func number(lit string, float bool, off int) (token, int, error) {
	n := len(lit)
	lit = strings.ReplaceAll(lit, "_", "")
	if float {
		f, err := strconv.ParseFloat(lit, 64)
		if err != nil {
			return token{}, 0, errAt(off, "bad number %q", lit)
		}
		return token{k: tFloat, f: f, s: lit, off: off}, n, nil
	}
	v, err := strconv.ParseInt(lit, 10, 64)
	if err != nil {
		return token{}, 0, errAt(off, "bad number %q", lit)
	}
	return token{k: tInt, n: v, s: lit, off: off}, n, nil
}

var escapes = map[byte]byte{'n': '\n', 't': '\t', 'r': '\r', 'b': '\b', 'f': '\f', 'v': '\v', 'a': '\a', '0': 0, '\\': '\\', '\'': '\'', '"': '"'}

var escapeWidth = map[byte]int{'x': 2, 'u': 4, 'U': 8}

// lexString decodes a Python string literal, as Jinja does. It returns the
// value and the length of the literal in src.
func lexString(src string, off int) (string, int, error) {
	q := src[0]
	var b strings.Builder
	for i := 1; i < len(src); i++ {
		c := src[i]
		if c == q {
			return b.String(), i + 1, nil
		}
		if c != '\\' || i+1 >= len(src) {
			b.WriteByte(c)
			continue
		}
		i++
		e := src[i]
		if v, ok := escapes[e]; ok {
			b.WriteByte(v)
			continue
		}
		if e == '\n' {
			continue
		}
		w, ok := escapeWidth[e]
		if !ok {
			b.WriteByte('\\')
			b.WriteByte(e)
			continue
		}
		if i+w >= len(src) {
			return "", 0, errAt(off+i, "short escape \\%c", e)
		}
		v, err := strconv.ParseUint(src[i+1:i+1+w], 16, 32)
		if err != nil || v > unicode.MaxRune {
			return "", 0, errAt(off+i, "bad escape \\%c%s", e, src[i+1:i+1+w])
		}
		b.WriteRune(rune(v))
		i += w
	}
	return "", 0, errAt(off, "the string has no end quote")
}

type segKind int

const (
	sText segKind = iota
	sOut
	sTag
)

// segment is a piece of the template: text, the inside of {{ }}, or the
// inside of {% %} with the trim marks removed.
type segment struct {
	k    segKind
	s    string
	off  int
	name string
}

// splitTemplate splits the source into text, output and tag segments. It
// skips string literals inside a tag, drops comments, and keeps the body
// of a raw block as text.
func splitTemplate(src string) ([]segment, error) {
	var segs []segment
	for i := 0; i < len(src); {
		j := indexOpen(src, i)
		if j < 0 {
			segs = append(segs, segment{k: sText, s: src[i:], off: i})
			break
		}
		if j > i {
			segs = append(segs, segment{k: sText, s: src[i:j], off: i})
		}
		kind := src[j+1]
		if kind == '#' {
			e := strings.Index(src[j+2:], "#}")
			if e < 0 {
				return nil, errAt(j, "the comment has no end")
			}
			i = j + 2 + e + 2
			continue
		}
		closer := "}}"
		if kind == '%' {
			closer = "%}"
		}
		e, err := findClose(src, j+2, closer)
		if err != nil {
			return nil, err
		}
		inner, innerOff := src[j+2:e], j+2
		if strings.HasPrefix(inner, "-") || strings.HasPrefix(inner, "+") {
			inner, innerOff = inner[1:], innerOff+1
		}
		if strings.HasSuffix(inner, "-") || strings.HasSuffix(inner, "+") {
			inner = inner[:len(inner)-1]
		}
		i = e + 2
		if kind == '{' {
			segs = append(segs, segment{k: sOut, s: inner, off: innerOff})
			continue
		}
		name := tagName(inner)
		if name == "" {
			return nil, errAt(j, "the tag has no name")
		}
		segs = append(segs, segment{k: sTag, s: inner, off: innerOff, name: name})
		if name == "raw" {
			k := rawEnd(src, i)
			if k < 0 {
				return nil, errAt(j, "the raw block has no endraw")
			}
			segs = append(segs, segment{k: sText, s: src[i:k], off: i}, segment{k: sTag, s: "endraw", name: "endraw", off: k})
			i = k + 2 + strings.Index(src[k+2:], "%}") + 2
		}
	}
	return segs, nil
}

func tagName(inner string) string {
	s := strings.TrimSpace(inner)
	j := 0
	for j < len(s) && (isLetter(s[j]) || isDigit(s[j])) {
		j++
	}
	return s[:j]
}

func indexOpen(src string, from int) int {
	for i := from; i+1 < len(src); i++ {
		if src[i] == '{' && (src[i+1] == '{' || src[i+1] == '%' || src[i+1] == '#') {
			return i
		}
	}
	return -1
}

// findClose finds the closing delimiter of a tag and skips string
// literals, so "}}" in a string does not end the tag.
func findClose(src string, from int, closer string) (int, error) {
	for i := from; i+1 < len(src); i++ {
		if c := src[i]; c == '\'' || c == '"' {
			_, n, err := lexString(src[i:], i)
			if err != nil {
				return 0, err
			}
			i += n - 1
			continue
		}
		if strings.HasPrefix(src[i:], closer) {
			return i, nil
		}
	}
	return 0, errAt(from, "the tag has no %s", closer)
}

func rawEnd(src string, from int) int {
	for i := from; ; {
		j := indexOpen(src, i)
		if j < 0 {
			return -1
		}
		if src[j+1] == '%' {
			if e := strings.Index(src[j+2:], "%}"); e >= 0 && tagName(strings.Trim(src[j+2:j+2+e], "-+")) == "endraw" {
				return j
			}
		}
		i = j + 2
	}
}
