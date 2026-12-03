package tmpl

import (
	"maps"
	"slices"
	"strings"
	"text/template/parse"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
)

// ParseGo parses a Go template, such as the TEMPLATE of an Ollama model,
// and lowers it into the AST of ParseJinja. It uses text/template/parse
// with SkipFuncCheck, which parses and never runs the template. A pipeline
// becomes a filter or a call, eq, ne, lt, le, gt, ge, and, or, not, index,
// slice and len become the Jinja forms, and a field becomes a lower case
// attribute, so .Content reads as content.
func ParseGo(src string) (t *Template, err error) {
	defer func() {
		if v := recover(); v != nil {
			t, err = nil, errAt(0, "the Go template parser stopped: %v", v)
		}
	}()
	tr := parse.New("t")
	tr.Mode = parse.SkipFuncCheck | parse.ParseComments
	trees := map[string]*parse.Tree{}
	if _, err := tr.Parse(src, "", "", trees); err != nil {
		return nil, &SyntaxError{Offset: 0, Reason: err.Error()}
	}
	t = &Template{Dialect: artifact.DialectGoTemplate, Source: src}
	for _, name := range slices.Sorted(maps.Keys(trees)) {
		if d := trees[name]; name != "t" && d.Root != nil {
			t.Body = append(t.Body, &Macro{Off: int(d.Root.Position()), Name: name, Body: lowerList(d.Root)})
		}
	}
	if root := trees["t"]; root != nil {
		t.Body = append(t.Body, lowerList(root.Root)...)
	}
	return t, nil
}

func lowerList(l *parse.ListNode) []Node {
	if l == nil {
		return nil
	}
	var out []Node
	for _, n := range l.Nodes {
		if x := lowerNode(n); x != nil {
			out = append(out, x)
		}
	}
	return out
}

func lowerNode(n parse.Node) Node {
	off := int(n.Position())
	switch x := n.(type) {
	case *parse.TextNode:
		return &Text{Off: off, S: string(x.Text)}
	case *parse.ActionNode:
		if len(x.Pipe.Decl) > 0 {
			return &Set{Off: off, Target: decls(x.Pipe), Value: lowerPipe(x.Pipe)}
		}
		return &Output{Off: off, X: lowerPipe(x.Pipe)}
	case *parse.IfNode:
		return &If{Off: off, Conds: []Expr{lowerPipe(x.Pipe)}, Bodies: [][]Node{lowerList(x.List), lowerList(x.ElseList)}}
	case *parse.WithNode:
		return &If{Off: off, Conds: []Expr{lowerPipe(x.Pipe)}, Bodies: [][]Node{lowerList(x.List), lowerList(x.ElseList)}}
	case *parse.RangeNode:
		f := &For{Off: off, Iter: lowerPipe(x.Pipe), Body: lowerList(x.List), Else: lowerList(x.ElseList)}
		for _, d := range x.Pipe.Decl {
			f.Targets = append(f.Targets, d.Ident[0])
		}
		return f
	case *parse.TemplateNode:
		return &Output{Off: off, X: &Call{Fn: &Name{N: x.Name}}}
	case *parse.BreakNode:
		return &Stmt{Off: off, Tag: "break"}
	case *parse.ContinueNode:
		return &Stmt{Off: off, Tag: "continue"}
	}
	return nil
}

func decls(p *parse.PipeNode) []Expr {
	var out []Expr
	for _, d := range p.Decl {
		out = append(out, &Name{N: d.Ident[0]})
	}
	return out
}

var goOps = map[string]string{"eq": "==", "ne": "!=", "lt": "<", "le": "<=", "gt": ">", "ge": ">=", "and": "and", "or": "or"}

func lowerPipe(p *parse.PipeNode) Expr {
	if p == nil {
		return nil
	}
	var prev Expr
	for _, c := range p.Cmds {
		prev = lowerCmd(c, prev)
	}
	return prev
}

// lowerCmd lowers one command of a pipeline. The value of the command
// before it becomes the last argument, as in Go.
func lowerCmd(c *parse.CommandNode, piped Expr) Expr {
	var args []Expr
	for _, a := range c.Args[1:] {
		args = append(args, lowerArg(a))
	}
	if piped != nil {
		args = append(args, piped)
	}
	id, ok := c.Args[0].(*parse.IdentifierNode)
	if !ok {
		if len(args) == 0 {
			return lowerArg(c.Args[0])
		}
		return &Call{Fn: lowerArg(c.Args[0]), Args: args}
	}
	switch {
	case goOps[id.Ident] != "" && len(args) >= 2:
		op := goOps[id.Ident]
		x := Expr(&Binary{Op: op, L: args[0], R: args[1]})
		for _, a := range args[2:] {
			if id.Ident == "eq" {
				x = &Binary{Op: "or", L: x, R: &Binary{Op: op, L: args[0], R: a}}
			} else {
				x = &Binary{Op: op, L: x, R: a}
			}
		}
		return x
	case id.Ident == "not" && len(args) == 1:
		return &Unary{Op: "not", X: args[0]}
	case id.Ident == "slice" && len(args) >= 1:
		s := &Slice{X: args[0]}
		if len(args) > 1 {
			s.Lo = args[1]
		}
		if len(args) > 2 {
			s.Hi = args[2]
		}
		return s
	case id.Ident == "index" && len(args) >= 2:
		x := args[0]
		for _, i := range args[1:] {
			x = &Index{X: x, I: i}
		}
		return x
	case id.Ident == "len" && len(args) == 1:
		return &Filter{X: args[0], Name: "length"}
	}
	return &Call{Fn: &Name{N: id.Ident}, Args: args}
}

func lowerArg(n parse.Node) Expr {
	switch x := n.(type) {
	case *parse.StringNode:
		return &Lit{V: x.Text, Off: int(x.Position())}
	case *parse.NumberNode:
		if x.IsInt {
			return &Lit{V: x.Int64, Off: -1}
		}
		return &Lit{V: x.Float64, Off: -1}
	case *parse.BoolNode:
		return &Lit{V: x.True, Off: -1}
	case *parse.NilNode:
		return &Lit{V: nil, Off: -1}
	case *parse.DotNode:
		return &Name{N: "dot"}
	case *parse.FieldNode:
		return fieldChain(&Name{N: "dot"}, x.Ident)
	case *parse.VariableNode:
		return fieldChain(&Name{N: x.Ident[0]}, x.Ident[1:])
	case *parse.ChainNode:
		return fieldChain(lowerArg(x.Node), x.Field)
	case *parse.PipeNode:
		return lowerPipe(x)
	case *parse.IdentifierNode:
		return &Call{Fn: &Name{N: x.Ident}}
	}
	return &Lit{V: n.String(), Off: -1}
}

func fieldChain(base Expr, ids []string) Expr {
	for _, id := range ids {
		base = &Attr{X: base, Name: strings.ToLower(id)}
	}
	return base
}
