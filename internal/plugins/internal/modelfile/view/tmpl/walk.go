package tmpl

// Walk visits each statement and expression under n, depth first. at is
// the offset of the innermost statement that holds the node, or -1. fn
// returns false to skip the children of a node.
func Walk(n any, fn func(x any, at int) bool) { walk(n, -1, fn) }

func walk(n any, at int, fn func(any, int) bool) {
	switch x := n.(type) {
	case nil:
		return
	case []Node:
		for _, c := range x {
			walk(c, at, fn)
		}
		return
	case []Expr:
		for _, c := range x {
			walk(c, at, fn)
		}
		return
	case Node:
		if x == nil {
			return
		}
		at = x.Pos()
	}
	if !fn(n, at) {
		return
	}
	each := func(xs ...any) {
		for _, c := range xs {
			walk(c, at, fn)
		}
	}
	switch x := n.(type) {
	case *Template:
		each(x.Body)
	case *Output:
		each(x.X)
	case *If:
		each(x.Conds)
		for _, b := range x.Bodies {
			each(b)
		}
	case *For:
		each(x.Iter, x.Filter, x.Body, x.Else)
	case *Set:
		each(x.Target, x.Value, x.Body)
	case *Macro:
		each(x.Defaults, x.Body)
	case *CallBlock:
		each(x.Call, x.Body)
	case *FilterBlock:
		each(x.Filter, x.Body)
	case *Block:
		each(x.Args, x.Body)
	case *Stmt:
		each(x.Args)
	case *Attr:
		each(x.X)
	case *Index:
		each(x.X, x.I)
	case *Slice:
		each(x.X, x.Lo, x.Hi, x.Step)
	case *Call:
		each(x.Fn, x.Args)
		for _, k := range x.Kwargs {
			each(k.V)
		}
	case *Filter:
		each(x.X, x.Args)
		for _, k := range x.Kwargs {
			each(k.V)
		}
	case *Test:
		each(x.X, x.Args)
	case *Binary:
		each(x.L, x.R)
	case *Unary:
		each(x.X)
	case *Cond:
		each(x.Then, x.If, x.Else)
	case *List:
		each(x.Items)
	case *Dict:
		each(x.Keys, x.Vals)
	}
}
