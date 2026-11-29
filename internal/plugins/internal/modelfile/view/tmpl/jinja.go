package tmpl

import (
	"slices"
	"strings"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
)

// maxDepth is the deepest nesting of blocks and of expressions that the
// parser takes. maxChain is the longest chain of one binary operator. Real
// templates stay far below both, and the limits keep a hostile template
// from a deep recursion in the parser and in the walks of the checks.
const (
	maxDepth = 128
	maxChain = 4096
)

// ParseJinja parses a Jinja chat template. It covers the syntax of real
// chat templates: conditionals anywhere, trailing commas, slices, keyword
// arguments, * and **, "is [not] test arg", adjacent string literals, and
// the generation tag. A tag that it does not know parses as a statement,
// or as a block when it has an end tag.
func ParseJinja(src string) (*Template, error) {
	segs, err := splitTemplate(src)
	if err != nil {
		return nil, err
	}
	p := &stmtParser{segs: segs}
	body, end, err := p.parseUntil()
	if err != nil {
		return nil, err
	}
	if end != nil {
		return nil, errAt(end.off, "unexpected {%% %s %%}", end.name)
	}
	return &Template{Dialect: artifact.DialectJinja, Source: src, Body: body}, nil
}

type stmtParser struct {
	segs  []segment
	i     int
	depth int
}

var pairedTags = map[string]bool{
	"if": true, "for": true, "macro": true, "call": true, "filter": true, "raw": true,
	"with": true, "block": true, "autoescape": true, "generation": true, "trans": true,
}

// parseUntil parses nodes up to the end of the template or a tag in stop,
// and returns that tag.
func (p *stmtParser) parseUntil(stop ...string) ([]Node, *segment, error) {
	var out []Node
	for p.i < len(p.segs) {
		s := p.segs[p.i]
		p.i++
		switch s.k {
		case sText:
			out = append(out, &Text{Off: s.off, S: s.s})
		case sOut:
			x, err := parseExprString(s.s, s.off)
			if err != nil {
				return nil, nil, err
			}
			out = append(out, &Output{Off: s.off, X: x})
		case sTag:
			if slices.Contains(stop, s.name) {
				return out, &s, nil
			}
			n, err := p.parseTag(s)
			if err != nil {
				return nil, nil, err
			}
			out = append(out, n)
		}
	}
	return out, nil, nil
}

func (p *stmtParser) body(s segment, stop ...string) ([]Node, *segment, error) {
	if p.depth++; p.depth > maxDepth {
		return nil, nil, errAt(s.off, "the blocks nest deeper than %d", maxDepth)
	}
	defer func() { p.depth-- }()
	b, end, err := p.parseUntil(stop...)
	if err != nil {
		return nil, nil, err
	}
	if end == nil {
		return nil, nil, errAt(s.off, "{%% %s %%} has no %s", s.name, stop[len(stop)-1])
	}
	return b, end, nil
}

func (p *stmtParser) parseTag(s segment) (Node, error) {
	at := strings.Index(s.s, s.name) + len(s.name)
	ep, err := newExprParser(s.s[at:], s.off+at)
	if err != nil {
		return nil, err
	}
	switch s.name {
	case "if":
		return p.ifTag(s, ep)
	case "for":
		return p.forTag(s, ep)
	case "set":
		return p.setTag(s, ep)
	case "macro":
		return p.macroTag(s, ep)
	case "call":
		n := &CallBlock{Off: s.off}
		if ep.peekOp("(") {
			if _, _, err := ep.callArgs(ep.next()); err != nil {
				return nil, err
			}
		}
		if n.Call, err = ep.full(); err != nil {
			return nil, err
		}
		n.Body, _, err = p.body(s, "endcall")
		return n, err
	case "filter":
		n := &FilterBlock{Off: s.off}
		if n.Filter, err = ep.filterChainOnly(); err != nil {
			return nil, err
		}
		n.Body, _, err = p.body(s, "endfilter")
		return n, err
	}
	if strings.HasPrefix(s.name, "end") || s.name == "elif" || s.name == "else" {
		return nil, errAt(s.off, "unexpected {%% %s %%}", s.name)
	}
	n := &Stmt{Off: s.off, Tag: s.name, Raw: strings.TrimSpace(s.s[at:])}
	if args, err := ep.argList(); err == nil {
		n.Args = args
	}
	if !pairedTags[s.name] {
		return n, nil
	}
	b, _, err := p.body(s, "end"+s.name)
	return &Block{Off: s.off, Tag: s.name, Args: n.Args, Body: b}, err
}

func (p *stmtParser) ifTag(s segment, ep *exprParser) (Node, error) {
	n := &If{Off: s.off}
	cond, err := ep.full()
	if err != nil {
		return nil, err
	}
	n.Conds = append(n.Conds, cond)
	for {
		b, end, err := p.body(s, "elif", "else", "endif")
		if err != nil {
			return nil, err
		}
		n.Bodies = append(n.Bodies, b)
		switch end.name {
		case "endif":
			return n, nil
		case "elif":
			at := strings.Index(end.s, "elif") + 4
			c, err := parseExprString(end.s[at:], end.off+at)
			if err != nil {
				return nil, err
			}
			n.Conds = append(n.Conds, c)
		case "else":
			b, _, err := p.body(s, "endif")
			if err != nil {
				return nil, err
			}
			n.Bodies = append(n.Bodies, b)
			return n, nil
		}
	}
}

func (p *stmtParser) forTag(s segment, ep *exprParser) (Node, error) {
	n := &For{Off: s.off}
	for {
		t := ep.next()
		if t.k != tName {
			return nil, errAt(t.off, "the for tag has no target")
		}
		n.Targets = append(n.Targets, t.s)
		if !ep.acceptOp(",") {
			break
		}
	}
	if !ep.acceptName("in") {
		return nil, errAt(s.off, "the for tag has no in")
	}
	var err error
	if n.Iter, err = ep.tuple(false); err != nil {
		return nil, err
	}
	if ep.acceptName("if") {
		if n.Filter, err = ep.or(); err != nil {
			return nil, err
		}
	}
	ep.acceptName("recursive")
	if err := ep.done(); err != nil {
		return nil, err
	}
	b, end, err := p.body(s, "else", "endfor")
	if err != nil {
		return nil, err
	}
	n.Body = b
	if end.name == "else" {
		n.Else, _, err = p.body(s, "endfor")
	}
	return n, err
}

func (p *stmtParser) setTag(s segment, ep *exprParser) (Node, error) {
	n := &Set{Off: s.off}
	for {
		t, err := ep.primary()
		if err != nil {
			return nil, err
		}
		if t, err = ep.postfix(t, false); err != nil {
			return nil, err
		}
		n.Target = append(n.Target, t)
		if !ep.acceptOp(",") {
			break
		}
	}
	var err error
	if ep.acceptOp("=") {
		if n.Value, err = ep.tuple(true); err != nil {
			return nil, err
		}
		return n, ep.done()
	}
	if ep.peekOp("|") {
		if n.Value, err = ep.filters(&Name{N: "__body__"}); err != nil {
			return nil, err
		}
	}
	if err := ep.done(); err != nil {
		return nil, err
	}
	n.Body, _, err = p.body(s, "endset")
	return n, err
}

func (p *stmtParser) macroTag(s segment, ep *exprParser) (Node, error) {
	t := ep.next()
	if t.k != tName {
		return nil, errAt(t.off, "the macro has no name")
	}
	n := &Macro{Off: s.off, Name: t.s}
	if err := ep.expectOp("("); err != nil {
		return nil, err
	}
	for !ep.acceptOp(")") {
		pt := ep.next()
		if pt.k != tName {
			return nil, errAt(pt.off, "bad macro parameter %q", pt.s)
		}
		n.Params = append(n.Params, pt.s)
		var d Expr
		if ep.acceptOp("=") {
			var err error
			if d, err = ep.expr(); err != nil {
				return nil, err
			}
		}
		n.Defaults = append(n.Defaults, d)
		if !ep.acceptOp(",") && !ep.peekOp(")") {
			return nil, errAt(ep.peek().off, "bad macro parameter list")
		}
	}
	var err error
	n.Body, _, err = p.body(s, "endmacro")
	return n, err
}

type exprParser struct {
	toks  []token
	i     int
	depth int
}

func newExprParser(src string, off int) (*exprParser, error) {
	toks, err := lexExpr(src, off)
	if err != nil {
		return nil, err
	}
	return &exprParser{toks: toks}, nil
}

func parseExprString(src string, off int) (Expr, error) {
	ep, err := newExprParser(src, off)
	if err != nil {
		return nil, err
	}
	return ep.full()
}

func (p *exprParser) peek() token { return p.toks[p.i] }

// peek2 returns the token after the next one, or the end token.
func (p *exprParser) peek2() token { return p.toks[min(p.i+1, len(p.toks)-1)] }

func (p *exprParser) next() token {
	t := p.toks[p.i]
	if t.k != tEOF {
		p.i++
	}
	return t
}

func (p *exprParser) peekOp(op string) bool { t := p.peek(); return t.k == tOp && t.s == op }

func (p *exprParser) peekName(n string) bool { t := p.peek(); return t.k == tName && t.s == n }

func (p *exprParser) acceptOp(op string) bool {
	if p.peekOp(op) {
		p.i++
		return true
	}
	return false
}

func (p *exprParser) acceptName(n string) bool {
	if p.peekName(n) {
		p.i++
		return true
	}
	return false
}

func (p *exprParser) expectOp(op string) error {
	if !p.acceptOp(op) {
		t := p.peek()
		return errAt(t.off, "want %q, got %q", op, t.s)
	}
	return nil
}

func (p *exprParser) done() error {
	if t := p.peek(); t.k != tEOF {
		return errAt(t.off, "unexpected %q", t.s)
	}
	return nil
}

// enter counts one level of nesting and fails past maxDepth.
func (p *exprParser) enter() error {
	if p.depth++; p.depth > maxDepth {
		return errAt(p.peek().off, "the expression nests deeper than %d", maxDepth)
	}
	return nil
}

func (p *exprParser) leave() { p.depth-- }

func (p *exprParser) full() (Expr, error) {
	x, err := p.tuple(true)
	if err != nil {
		return nil, err
	}
	return x, p.done()
}

// argList parses the arguments of a tag that the parser does not know. It
// keeps what parses, as in "with a=1" or "import x as y".
func (p *exprParser) argList() ([]Expr, error) {
	var out []Expr
	for p.peek().k != tEOF {
		x, err := p.expr()
		if err != nil {
			return out, err
		}
		out = append(out, x)
		if !p.acceptOp(",") {
			p.next()
		}
	}
	return out, nil
}

// tuple parses "a, b" as a tuple with no parentheses.
func (p *exprParser) tuple(withCond bool) (Expr, error) {
	parse := p.or
	if withCond {
		parse = p.expr
	}
	x, err := parse()
	if err != nil {
		return nil, err
	}
	if !p.peekOp(",") {
		return x, nil
	}
	l := &List{Items: []Expr{x}, Tuple: true}
	for p.acceptOp(",") {
		if t := p.peek(); t.k == tEOF || t.k == tName && t.s == "if" || t.k == tOp && t.s == ")" {
			break
		}
		y, err := parse()
		if err != nil {
			return nil, err
		}
		l.Items = append(l.Items, y)
	}
	return l, nil
}

// expr parses a conditional expression: a if c else b.
func (p *exprParser) expr() (Expr, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer p.leave()
	x, err := p.or()
	if err != nil {
		return nil, err
	}
	for p.acceptName("if") {
		c, err := p.or()
		if err != nil {
			return nil, err
		}
		var e Expr
		if p.acceptName("else") {
			if e, err = p.expr(); err != nil {
				return nil, err
			}
		}
		x = &Cond{Then: x, If: c, Else: e}
	}
	return x, nil
}

func (p *exprParser) or() (Expr, error)  { return p.binLeft(p.and, "or") }
func (p *exprParser) and() (Expr, error) { return p.binLeft(p.not, "and") }

func (p *exprParser) binLeft(sub func() (Expr, error), ops ...string) (Expr, error) {
	x, err := sub()
	if err != nil {
		return nil, err
	}
	for n := 0; ; n++ {
		i := slices.IndexFunc(ops, func(op string) bool { return p.peekName(op) || p.peekOp(op) })
		if i < 0 {
			return x, nil
		}
		if n >= maxChain {
			return nil, errAt(p.peek().off, "a chain of %q is longer than %d", ops[i], maxChain)
		}
		p.next()
		y, err := sub()
		if err != nil {
			return nil, err
		}
		x = &Binary{Op: ops[i], L: x, R: y}
	}
}

func (p *exprParser) not() (Expr, error) {
	if !p.acceptName("not") {
		return p.compare()
	}
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer p.leave()
	x, err := p.not()
	if err != nil {
		return nil, err
	}
	return &Unary{Op: "not", X: x}, nil
}

var compareOps = map[string]bool{"==": true, "!=": true, "<": true, ">": true, "<=": true, ">=": true}

func (p *exprParser) compare() (Expr, error) {
	x, err := p.math1()
	if err != nil {
		return nil, err
	}
	for n := 0; ; n++ {
		var op string
		switch t := p.peek(); {
		case t.k == tOp && compareOps[t.s]:
			op = t.s
			p.next()
		case p.peekName("in"):
			op = "in"
			p.next()
		case p.peekName("not") && p.peek2().k == tName && p.peek2().s == "in":
			op = "not in"
			p.i += 2
		default:
			return x, nil
		}
		if n >= maxChain {
			return nil, errAt(p.peek().off, "a chain of comparisons is longer than %d", maxChain)
		}
		y, err := p.math1()
		if err != nil {
			return nil, err
		}
		x = &Binary{Op: op, L: x, R: y}
	}
}

func (p *exprParser) math1() (Expr, error)  { return p.binLeft(p.concat, "+", "-") }
func (p *exprParser) concat() (Expr, error) { return p.binLeft(p.math2, "~") }
func (p *exprParser) math2() (Expr, error)  { return p.binLeft(p.pow, "*", "/", "//", "%") }
func (p *exprParser) pow() (Expr, error)    { return p.binLeft(p.unary, "**") }

func (p *exprParser) unary() (Expr, error) {
	if p.peekOp("-") || p.peekOp("+") {
		if err := p.enter(); err != nil {
			return nil, err
		}
		defer p.leave()
		op := p.next().s
		x, err := p.unary()
		if err != nil {
			return nil, err
		}
		return &Unary{Op: op, X: x}, nil
	}
	x, err := p.primary()
	if err != nil {
		return nil, err
	}
	if x, err = p.postfix(x, true); err != nil {
		return nil, err
	}
	return p.filters(x)
}

func (p *exprParser) primary() (Expr, error) {
	t := p.next()
	switch t.k {
	case tStr:
		s := t.s
		for p.peek().k == tStr {
			s += p.next().s
		}
		return &Lit{V: s, Off: t.off}, nil
	case tInt:
		return &Lit{V: t.n, Off: -1}, nil
	case tFloat:
		return &Lit{V: t.f, Off: -1}, nil
	case tName:
		switch t.s {
		case "true", "True":
			return &Lit{V: true, Off: -1}, nil
		case "false", "False":
			return &Lit{V: false, Off: -1}, nil
		case "none", "None":
			return &Lit{V: nil, Off: -1}, nil
		}
		return &Name{N: t.s}, nil
	case tOp:
		if t.s == "(" || t.s == "[" || t.s == "{" {
			if err := p.enter(); err != nil {
				return nil, err
			}
			defer p.leave()
		}
		switch t.s {
		case "(":
			if p.acceptOp(")") {
				return &List{Tuple: true}, nil
			}
			x, err := p.tuple(true)
			if err != nil {
				return nil, err
			}
			p.acceptOp(",")
			return x, p.expectOp(")")
		case "[":
			l := &List{}
			for !p.acceptOp("]") {
				x, err := p.expr()
				if err != nil {
					return nil, err
				}
				l.Items = append(l.Items, x)
				if !p.acceptOp(",") {
					return l, p.expectOp("]")
				}
			}
			return l, nil
		case "{":
			d := &Dict{}
			for !p.acceptOp("}") {
				k, err := p.expr()
				if err != nil {
					return nil, err
				}
				if err := p.expectOp(":"); err != nil {
					return nil, err
				}
				v, err := p.expr()
				if err != nil {
					return nil, err
				}
				d.Keys, d.Vals = append(d.Keys, k), append(d.Vals, v)
				if !p.acceptOp(",") {
					return d, p.expectOp("}")
				}
			}
			return d, nil
		}
	}
	return nil, errAt(t.off, "unexpected %q", t.s)
}

func (p *exprParser) postfix(x Expr, calls bool) (Expr, error) {
	for n := 0; ; n++ {
		if n >= maxChain {
			return nil, errAt(p.peek().off, "a chain of attributes is longer than %d", maxChain)
		}
		switch {
		case p.acceptOp("."):
			t := p.next()
			switch t.k {
			case tName:
				x = &Attr{X: x, Name: t.s}
			case tInt:
				x = &Index{X: x, I: &Lit{V: t.n, Off: -1}}
			default:
				return nil, errAt(t.off, "bad attribute %q", t.s)
			}
		case p.acceptOp("["):
			var err error
			if x, err = p.subscript(x); err != nil {
				return nil, err
			}
		case calls && p.peekOp("("):
			args, kw, err := p.callArgs(p.next())
			if err != nil {
				return nil, err
			}
			x = &Call{Fn: x, Args: args, Kwargs: kw}
		default:
			return x, nil
		}
	}
}

func (p *exprParser) subscript(x Expr) (Expr, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer p.leave()
	var lo, hi, step Expr
	var err error
	if !p.peekOp(":") {
		if lo, err = p.tuple(true); err != nil {
			return nil, err
		}
	}
	if !p.acceptOp(":") {
		return &Index{X: x, I: lo}, p.expectOp("]")
	}
	if !p.peekOp("]") && !p.peekOp(":") {
		if hi, err = p.expr(); err != nil {
			return nil, err
		}
	}
	if p.acceptOp(":") && !p.peekOp("]") {
		if step, err = p.expr(); err != nil {
			return nil, err
		}
	}
	return &Slice{X: x, Lo: lo, Hi: hi, Step: step}, p.expectOp("]")
}

// callArgs parses the arguments after the open parenthesis open.
func (p *exprParser) callArgs(open token) ([]Expr, []KW, error) {
	if err := p.enter(); err != nil {
		return nil, nil, err
	}
	defer p.leave()
	var args []Expr
	var kws []KW
	for !p.acceptOp(")") {
		if p.peek().k == tEOF {
			return nil, nil, errAt(open.off, "the call has no )")
		}
		if !p.acceptOp("**") {
			p.acceptOp("*")
		}
		if t := p.peek(); t.k == tName && p.peek2().k == tOp && p.peek2().s == "=" {
			p.i += 2
			v, err := p.expr()
			if err != nil {
				return nil, nil, err
			}
			kws = append(kws, KW{K: t.s, V: v})
		} else {
			v, err := p.expr()
			if err != nil {
				return nil, nil, err
			}
			args = append(args, v)
		}
		if !p.acceptOp(",") {
			return args, kws, p.expectOp(")")
		}
	}
	return args, kws, nil
}

var testArgStop = map[string]bool{"and": true, "or": true, "else": true, "if": true, "in": true, "is": true, "not": true}

// filters parses the "| f(args)" chains and the "is [not] test" suffixes.
func (p *exprParser) filters(x Expr) (Expr, error) {
	for n := 0; ; n++ {
		if n >= maxChain {
			return nil, errAt(p.peek().off, "a chain of filters is longer than %d", maxChain)
		}
		switch {
		case p.acceptOp("|"):
			t := p.next()
			if t.k != tName {
				return nil, errAt(t.off, "bad filter %q", t.s)
			}
			name := t.s
			for p.peekOp(".") {
				p.next()
				name += "." + p.next().s
			}
			f := &Filter{X: x, Name: name}
			if p.peekOp("(") {
				var err error
				if f.Args, f.Kwargs, err = p.callArgs(p.next()); err != nil {
					return nil, err
				}
			}
			x = f
		case p.acceptName("is"):
			tc := &Test{X: x, Neg: p.acceptName("not")}
			t := p.next()
			if t.k != tName {
				return nil, errAt(t.off, "bad test %q", t.s)
			}
			tc.Name = t.s
			if p.peekOp("(") {
				args, _, err := p.callArgs(p.next())
				if err != nil {
					return nil, err
				}
				tc.Args = args
			} else if nt := p.peek(); nt.k == tStr || nt.k == tInt || nt.k == tFloat || nt.k == tName && !testArgStop[nt.s] {
				a, err := p.primary()
				if err != nil {
					return nil, err
				}
				if a, err = p.postfix(a, true); err != nil {
					return nil, err
				}
				tc.Args = []Expr{a}
			}
			x = tc
		default:
			return x, nil
		}
	}
}

func (p *exprParser) filterChainOnly() (Expr, error) {
	p.toks = append([]token{{k: tOp, s: "|"}}, p.toks...)
	x, err := p.filters(&Name{N: "__body__"})
	if err != nil {
		return nil, err
	}
	return x, p.done()
}
