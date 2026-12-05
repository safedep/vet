//go:build cgo

package codeusage

import sitter "github.com/smacker/go-tree-sitter"

// markOuterCalls sets the outer call of each match of a hash descriptor
// that is an argument of another crypto call of the file, as hashes.SHA1()
// in hmac.HMAC(key, hashes.SHA1()). The descriptor can also be an argument
// of a call in the arguments, as hashes.SHA1() in
// padding.OAEP(mgf=padding.MGF1(hashes.SHA1())).
func markOuterCalls(ms []Match, tree *sitter.Tree, blocks cryptoBlocks) {
	calls := map[int][]int{}
	var descriptors []int
	for i, m := range ms {
		if m.Condition < 0 {
			continue
		}
		b, ok := blocks.effective(m.Signature.ID, m.ConditionLanguage, m.Condition)
		switch {
		case !ok:
		case b.Descriptor:
			descriptors = append(descriptors, i)
		default:
			calls[m.Line] = append(calls[m.Line], m.Column)
		}
	}
	if tree == nil || len(descriptors) == 0 || len(calls) == 0 {
		return
	}
	root := tree.RootNode()
	for _, i := range descriptors {
		ms[i].Outer = outerCall(root, ms[i], calls)
	}
}

// outerCall returns the nearest crypto call of calls, by line, that takes
// the call of m as an argument, or nil.
func outerCall(root *sitter.Node, m Match, calls map[int][]int) *OuterCall {
	at := point(m.Line, m.Column)
	call := callAt(root.NamedDescendantForPointRange(at, at), at)
	for direct := true; call != nil; direct = false {
		outer := callOfArgument(call)
		if outer == nil {
			return nil
		}
		if line, column, ok := calleeSite(outer, calls); ok {
			return &OuterCall{Line: line, Column: column, Direct: direct}
		}
		call = outer
	}
	return nil
}

// callAt returns the call whose callee holds the point at.
func callAt(n *sitter.Node, at sitter.Point) *sitter.Node {
	for ; n != nil; n = n.Parent() {
		if args := n.ChildByFieldName("arguments"); args != nil && before(at, args.StartPoint()) {
			return n
		}
	}
	return nil
}

// callOfArgument returns the call that takes n as an argument, also as a
// keyword argument, or nil.
func callOfArgument(n *sitter.Node) *sitter.Node {
	arg := n.Parent()
	if arg != nil && arg.Type() == "keyword_argument" {
		arg = arg.Parent()
	}
	if arg == nil {
		return nil
	}
	call := arg.Parent()
	if call == nil {
		return nil
	}
	if args := call.ChildByFieldName("arguments"); args == nil || !args.Equal(arg) {
		return nil
	}
	return call
}

// calleeSite returns the site of a crypto call in the callee of call,
// before its arguments.
func calleeSite(call *sitter.Node, calls map[int][]int) (line, column int, ok bool) {
	start, end := call.StartPoint(), call.ChildByFieldName("arguments").StartPoint()
	for line := int(start.Row) + 1; line <= int(end.Row)+1; line++ {
		for _, column := range calls[line] {
			if at := point(line, column); !before(at, start) && before(at, end) {
				return line, column, true
			}
		}
	}
	return 0, 0, false
}

// point returns the tree-sitter point of a line and a column of a match,
// which count from 1.
func point(line, column int) sitter.Point {
	return sitter.Point{Row: uint32(line - 1), Column: uint32(column - 1)}
}

func before(a, b sitter.Point) bool {
	return a.Row < b.Row || (a.Row == b.Row && a.Column < b.Column)
}
