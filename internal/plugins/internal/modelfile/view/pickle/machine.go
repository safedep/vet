package pickle

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
)

type (
	value  any
	vStr   string
	vBytes []byte
	// vBlob is a literal over InlineMax, by its place in the source.
	vBlob  struct{ off, n int64 }
	vInt   string
	vFloat float64
	vNone  struct{}
	vBool  bool
	vTuple []value
	vList  struct{ items []value }
	vDict  struct {
		n     int
		items []value
	}
	vSet    struct{ n int }
	vPers   struct{ pid value }
	vUnk    string
	vGlobal struct {
		ref     Ref
		dynamic bool
	}
	vObj struct {
		op     string
		callee value
		args   value
	}
)

// maxItems is the count of items of a list or a dict that the view keeps.
// The grade reads the globals and the top level arguments of a call, never
// the items of a container, so the view keeps only enough to render one.
// A list of a million tensors then costs no more memory than a short one.
const maxItems = 64

// maxLong is the longest LONG1 or LONG4 that the view converts to a
// number. A longer one costs time and shows nothing.
const maxLong = 64

// maxRootDepth is the longest chain of calls that rootGlobal follows to
// the global at its start. A real model calls the result of a call once
// or twice. Past the limit the call has no root, and the check grades it
// as a call of a value that it fetched at load time.
const maxRootDepth = 16

// maxRenderDepth and maxRenderString bound the text of a value in a
// record: the nesting of tuples, and the length of one string.
const (
	maxRenderDepth  = 4
	maxRenderString = 60
)

// env is the state that the streams of one analysis share.
type env struct {
	lim  Limits
	held int64
}

type machine struct {
	*env
	c      *cursor
	src    io.ReaderAt
	depth  int
	stack  []value
	marks  [][]value
	marked int
	memo   map[uint64]value
	s      *Stream
	proto  int
	result value
	seen   map[string]int
}

var errStop = errors.New("stop")

// analyze reads one stream at off. It returns the stream and the value
// that STOP returns.
func analyze(e *env, src io.ReaderAt, size, off int64, depth int) (*Stream, value) {
	return analyzeAt(e, &cursor{src: src, size: size, pos: off}, depth)
}

// analyzeAt reads one stream at the position of c, and leaves c after
// STOP. The records of a framed member share one cursor, so the records
// and the raw bytes in one window cost one read.
func analyzeAt(e *env, c *cursor, depth int) (*Stream, value) {
	m := &machine{
		env: e, src: c.src, depth: depth, memo: map[uint64]value{}, seen: map[string]int{},
		c: c, s: &Stream{Offset: c.pos},
	}
	err := m.run()
	m.s.End, m.s.Protocol = m.c.pos, m.proto
	if errors.Is(err, errStop) {
		m.s.Complete = true
	} else {
		m.s.Err = err
	}
	return m.s, m.result
}

func (m *machine) run() error {
	for {
		if m.s.Opcodes >= m.lim.Opcodes {
			return fmt.Errorf("the stream has more than %d opcodes", m.lim.Opcodes)
		}
		off := m.c.pos
		b, err := m.c.byte()
		if err != nil {
			return fmt.Errorf("no STOP: %w", err)
		}
		op := opcodes[b]
		if op.name == "" {
			return fmt.Errorf("invalid opcode 0x%02x at %d", b, off)
		}
		m.s.Opcodes++
		if err := m.step(b, op, off); err != nil {
			return err
		}
		if len(m.stack)+m.marked+len(m.marks)+len(m.memo) > m.lim.Values {
			return fmt.Errorf("the stream holds more than %d values at %d", m.lim.Values, off)
		}
	}
}

func (m *machine) push(v value) { m.stack = append(m.stack, v) }

func (m *machine) pop() (value, error) {
	if len(m.stack) == 0 {
		return nil, fmt.Errorf("stack underflow at %d", m.c.pos-1)
	}
	v := m.stack[len(m.stack)-1]
	m.stack = m.stack[:len(m.stack)-1]
	return v, nil
}

func (m *machine) top() (value, error) {
	if len(m.stack) == 0 {
		return nil, fmt.Errorf("stack underflow at %d", m.c.pos-1)
	}
	return m.stack[len(m.stack)-1], nil
}

func (m *machine) mark() {
	m.marks = append(m.marks, m.stack)
	m.marked += len(m.stack)
	m.stack = nil
}

func (m *machine) popMark() ([]value, error) {
	if len(m.marks) == 0 {
		return nil, fmt.Errorf("no mark at %d", m.c.pos-1)
	}
	items := m.stack
	m.stack = m.marks[len(m.marks)-1]
	m.marks = m.marks[:len(m.marks)-1]
	m.marked -= len(m.stack)
	return items, nil
}

// payload reads a literal with a length of n bytes. A literal over
// InlineMax, or over the bytes that the analysis can still hold, stays in
// the source by its offset.
func (m *machine) payload(n int, str bool) (value, error) {
	l, err := m.c.uint(n)
	if err != nil {
		return nil, err
	}
	if l > uint64(m.c.left()) {
		return nil, fmt.Errorf("the stream ends at %d: a literal of %d bytes runs past the %d bytes left", m.c.pos, l, m.c.left())
	}
	if l > InlineMax || m.held+int64(l) > m.lim.Held {
		off := m.c.pos
		if err := m.c.skip(int64(l)); err != nil {
			return nil, err
		}
		if str {
			return vUnk(fmt.Sprintf("string of %d bytes", l)), nil
		}
		return vBlob{off: off, n: int64(l)}, nil
	}
	b, err := m.c.read(int64(l))
	if err != nil {
		return nil, err
	}
	m.held += int64(l)
	if str {
		return vStr(b), nil
	}
	return vBytes(b), nil
}

// width is the size in bytes of the integer argument of an opcode, or of
// the length of its literal.
func width(b byte) int {
	switch opcodes[b].arg {
	case argU1, argLen1, argLongLen1:
		return 1
	case argU2:
		return 2
	case argLen8, argU8:
		return 8
	}
	return 4
}

func (m *machine) step(b byte, op opInfo, off int64) error {
	switch b {
	case opMark:
		m.mark()
	case opStop:
		v, err := m.pop()
		if err != nil {
			return err
		}
		m.result = v
		return errStop
	case opPop:
		if len(m.stack) == 0 {
			_, err := m.popMark()
			return err
		}
		_, err := m.pop()
		return err
	case opPopMark:
		_, err := m.popMark()
		return err
	case opDup:
		v, err := m.top()
		if err != nil {
			return err
		}
		m.push(v)
	case opFloat:
		l, err := m.c.line()
		if err != nil {
			return err
		}
		f, _ := strconv.ParseFloat(l, 64)
		m.push(vFloat(f))
	case opInt:
		l, err := m.c.line()
		if err != nil {
			return err
		}
		switch l {
		case "00":
			m.push(vBool(false))
		case "01":
			m.push(vBool(true))
		default:
			m.push(vInt(l))
		}
	case opLong:
		l, err := m.c.line()
		if err != nil {
			return err
		}
		m.push(vInt(strings.TrimSuffix(l, "L")))
	case opBinInt:
		v, err := m.c.uint(4)
		if err != nil {
			return err
		}
		m.push(vInt(strconv.FormatInt(int64(int32(uint32(v))), 10)))
	case opBinInt1, opBinInt2:
		v, err := m.c.uint(width(b))
		if err != nil {
			return err
		}
		m.push(vInt(strconv.FormatUint(v, 10)))
	case opLong1, opLong4:
		v, err := m.payload(width(b), false)
		if err != nil {
			return err
		}
		m.push(long(v))
	case opBinFloat:
		buf, err := m.c.read(8)
		if err != nil {
			return err
		}
		m.push(vFloat(math.Float64frombits(binary.BigEndian.Uint64(buf))))
	case opNone:
		m.push(vNone{})
	case opNewTrue:
		m.push(vBool(true))
	case opNewFalse:
		m.push(vBool(false))
	case opString:
		l, err := m.c.line()
		if err != nil {
			return err
		}
		m.push(vStr(unquote(l)))
	case opUnicode:
		l, err := m.c.line()
		if err != nil {
			return err
		}
		m.push(vStr(l))
	case opBinString, opBinUnicode, opShortBinString, opShortBinUnicode, opBinUnicode8,
		opBinBytes, opShortBinBytes, opBinBytes8, opByteArray8:
		v, err := m.payload(width(b), !strings.Contains(op.name, "BYTE"))
		if err != nil {
			return err
		}
		m.push(v)
	case opNextBuffer, opReadonlyBuffer:
		m.push(vUnk("out-of-band buffer"))
	case opEmptyTuple:
		m.push(vTuple{})
	case opTuple1, opTuple2, opTuple3:
		n := int(b-opTuple1) + 1
		if len(m.stack) < n {
			return fmt.Errorf("stack underflow at %d", off)
		}
		t := slices.Clone(vTuple(m.stack[len(m.stack)-n:]))
		m.stack = m.stack[:len(m.stack)-n]
		m.push(t)
	case opTuple:
		items, err := m.popMark()
		if err != nil {
			return err
		}
		m.push(vTuple(items))
	case opEmptyList:
		m.push(&vList{})
	case opList:
		items, err := m.popMark()
		if err != nil {
			return err
		}
		m.push(&vList{items: capped(items)})
	case opEmptyDict:
		m.push(&vDict{})
	case opDict:
		items, err := m.popMark()
		if err != nil {
			return err
		}
		m.push(&vDict{n: len(items) / 2, items: capped(items)})
	case opEmptySet:
		m.push(&vSet{})
	case opFrozenSet:
		items, err := m.popMark()
		if err != nil {
			return err
		}
		m.push(&vSet{n: len(items)})
	case opAppend, opAppends, opSetItem, opSetItems, opAddItems:
		return m.mutate(b, op.name, off)
	case opGet, opBinGet, opLongBinGet:
		idx, err := m.memoIndex(b)
		if err != nil {
			return err
		}
		v, ok := m.memo[idx]
		if !ok {
			// CPython stops here. The view goes on, so that it reports
			// the opcodes after the break too.
			v = vUnk(fmt.Sprintf("memo[%d] is not set", idx))
		}
		m.push(v)
	case opPut, opBinPut, opLongBinPut:
		idx, err := m.memoIndex(b)
		if err != nil {
			return err
		}
		v, err := m.top()
		if err != nil {
			return err
		}
		m.memo[idx] = v
	case opMemoize:
		v, err := m.top()
		if err != nil {
			return err
		}
		m.memo[uint64(len(m.memo))] = v
	case opProto:
		v, err := m.c.uint(1)
		if err != nil {
			return err
		}
		m.proto = int(v)
	case opFrame:
		if _, err := m.c.uint(8); err != nil {
			return err
		}
	case opGlobal:
		mod, name, err := m.twoLines()
		if err != nil {
			return err
		}
		m.push(m.resolve(op.name, off, mod, name))
	case opStackGlobal:
		nameV, err := m.pop()
		if err != nil {
			return err
		}
		modV, err := m.pop()
		if err != nil {
			return err
		}
		ms, mok := modV.(vStr)
		ns, nok := nameV.(vStr)
		if mok && nok {
			m.push(m.resolve(op.name, off, string(ms), string(ns)))
			return nil
		}
		g := vGlobal{ref: Ref{Module: m.render(modV), Name: m.render(nameV)}, dynamic: true}
		m.addImport(Import{Ref: g.ref, Op: op.name, Offset: off, Dynamic: true, Origin: "operands that are not constant strings"})
		m.push(g)
	case opInst:
		mod, name, err := m.twoLines()
		if err != nil {
			return err
		}
		g := m.resolve(op.name, off, mod, name)
		args, err := m.popMark()
		if err != nil {
			return err
		}
		m.call(op.name, off, g, vTuple(args))
	case opObj:
		items, err := m.popMark()
		if err != nil {
			return err
		}
		if len(items) == 0 {
			return fmt.Errorf("OBJ with no class at %d", off)
		}
		m.call(op.name, off, items[0], vTuple(items[1:]))
	case opReduce, opNewObj:
		args, err := m.pop()
		if err != nil {
			return err
		}
		fn, err := m.pop()
		if err != nil {
			return err
		}
		m.call(op.name, off, fn, args)
	case opNewObjEx:
		kw, err := m.pop()
		if err != nil {
			return err
		}
		args, err := m.pop()
		if err != nil {
			return err
		}
		cls, err := m.pop()
		if err != nil {
			return err
		}
		m.call(op.name, off, cls, vTuple{args, kw})
	case opBuild:
		return m.build(off)
	case opPersID:
		l, err := m.c.line()
		if err != nil {
			return err
		}
		m.s.PersIDs++
		m.push(vPers{pid: vStr(l)})
	case opBinPersID:
		pid, err := m.pop()
		if err != nil {
			return err
		}
		m.s.PersIDs++
		m.push(vPers{pid: pid})
	case opExt1, opExt2, opExt4:
		code, err := m.c.uint(width(b))
		if err != nil {
			return err
		}
		// The copyreg extension registry of a stock interpreter is empty. A
		// code resolves only when code that ran before registered it.
		g := vGlobal{ref: Ref{Module: "<copyreg-extension>", Name: strconv.FormatUint(code, 10)}, dynamic: true}
		m.addImport(Import{Ref: g.ref, Op: op.name, Offset: off, Dynamic: true, Origin: "an extension registry code"})
		m.push(g)
	default:
		return fmt.Errorf("the view does not handle the opcode %s at %d", op.name, off)
	}
	return nil
}

func (m *machine) twoLines() (string, string, error) {
	mod, err := m.c.line()
	if err != nil {
		return "", "", err
	}
	name, err := m.c.line()
	return mod, name, err
}

func capped(items []value) []value {
	if len(items) > maxItems {
		return items[:maxItems]
	}
	return items
}

func long(v value) value {
	b, ok := v.(vBytes)
	if !ok || len(b) > maxLong {
		return vUnk("long integer")
	}
	return vInt(decodeLong(b))
}

func (m *machine) memoIndex(b byte) (uint64, error) {
	switch b {
	case opGet, opPut:
		l, err := m.c.line()
		if err != nil {
			return 0, err
		}
		return strconv.ParseUint(l, 10, 64)
	case opBinGet, opBinPut:
		return m.c.uint(1)
	}
	return m.c.uint(4)
}

// build records BUILD, which calls __setstate__ of the object or updates
// its __dict__.
func (m *machine) build(off int64) error {
	state, err := m.pop()
	if err != nil {
		return err
	}
	obj, err := m.top()
	if err != nil {
		return err
	}
	c := Call{Op: "BUILD", Offset: off, Args: m.render(state)}
	if r, ok := classOf(obj); ok {
		c.Callee = &r
	} else {
		c.Indirect = m.render(obj)
	}
	m.addCall(c)
	if c.Callee != nil && c.Callee.String() == "joblib.numpy_pickle.NumpyArrayWrapper" {
		return m.skipJoblibArray(off, state)
	}
	return nil
}

func (m *machine) mutate(b byte, name string, off int64) error {
	var items []value
	switch b {
	case opAppend:
		v, err := m.pop()
		if err != nil {
			return err
		}
		items = []value{v}
	case opSetItem:
		v, err := m.pop()
		if err != nil {
			return err
		}
		k, err := m.pop()
		if err != nil {
			return err
		}
		items = []value{k, v}
	default:
		var err error
		if items, err = m.popMark(); err != nil {
			return err
		}
	}
	target, err := m.top()
	if err != nil {
		return err
	}
	switch t := target.(type) {
	case *vList:
		if len(t.items) < maxItems {
			t.items = capped(append(t.items, items...))
		}
	case *vDict:
		t.n += len(items) / 2
		if len(t.items) < maxItems {
			t.items = capped(append(t.items, items...))
		}
	case *vSet:
		t.n += len(items)
	default:
		// On an object that is not a container, these opcodes call its
		// append, extend or __setitem__ method.
		c := Call{Op: name, Offset: off}
		if r, ok := classOf(target); ok {
			c.Callee = &r
		} else {
			c.Indirect = m.render(target)
		}
		m.addCall(c)
	}
	return nil
}

func classOf(v value) (Ref, bool) {
	switch o := v.(type) {
	case vObj:
		if g, ok := o.callee.(vGlobal); ok && !g.dynamic {
			return g.ref, true
		}
	case vGlobal:
		if !o.dynamic {
			return o.ref, true
		}
	}
	return Ref{}, false
}

func (m *machine) resolve(op string, off int64, mod, name string) vGlobal {
	raw := mod
	if m.proto < 3 {
		mod, name = fixImports(mod, name)
	}
	g := vGlobal{ref: Ref{Module: mod, Name: name}}
	i := Import{Ref: g.ref, Op: op, Offset: off}
	if raw != mod {
		i.RawModule = raw
	}
	m.addImport(i)
	return g
}

// addImport records an import once, with the offset of its first use.
func (m *machine) addImport(i Import) {
	k := fmt.Sprintf("i\x00%s\x00%s\x00%s\x00%t", i.Module, i.Name, i.RawModule, i.Dynamic)
	if n, ok := m.seen[k]; ok {
		m.s.Imports[n].Count++
		return
	}
	if !m.room() {
		return
	}
	i.Count = 1
	m.seen[k] = len(m.s.Imports)
	m.s.Imports = append(m.s.Imports, i)
}

// addCall records a call once for each shape, with the offset of its first
// use. The shape leaves out the rendered arguments, so the many calls of a
// torch file to one function are one record.
func (m *machine) addCall(c Call) {
	k := fmt.Sprintf("c\x00%s\x00%v\x00%s\x00%v\x00%q\x00%v\x00%t", c.Op, c.Callee, c.Indirect, c.Root, c.ArgStrs, c.ArgRefs, c.ArgDynamic)
	if n, ok := m.seen[k]; ok {
		m.s.Calls[n].Count++
		return
	}
	if !m.room() {
		return
	}
	c.Count = 1
	m.seen[k] = len(m.s.Calls)
	m.s.Calls = append(m.s.Calls, c)
}

func (m *machine) room() bool {
	if len(m.s.Imports)+len(m.s.Calls) >= m.lim.Records {
		m.s.Truncated = true
		return false
	}
	return true
}

// loaders are the callables that unpickle the bytes of their first
// argument. The view reads those bytes as a nested stream.
var loaders = map[string]bool{
	"pickle.loads": true, "_pickle.loads": true, "pickle._loads": true, "pickle.load": true, "_pickle.load": true,
	"dill.loads": true, "dill._dill.loads": true, "cloudpickle.loads": true, "numpy.loads": true,
	"joblib.load": true, "torch.load": true, "torch.serialization.load": true, "torch.storage._load_from_bytes": true,
}

func (m *machine) call(op string, off int64, fn, args value) {
	c := Call{Op: op, Offset: off, Args: m.render(args)}
	if g, ok := fn.(vGlobal); ok && !g.dynamic {
		r := g.ref
		c.Callee = &r
	} else {
		c.Indirect = m.render(fn)
		c.Root = rootGlobal(fn, 0)
	}
	if t, ok := args.(vTuple); ok {
		for _, a := range t {
			switch x := a.(type) {
			case vStr:
				c.ArgStrs = append(c.ArgStrs, string(x))
			case vGlobal:
				if x.dynamic {
					c.ArgDynamic = true
				} else {
					c.ArgRefs = append(c.ArgRefs, x.ref)
				}
			case vObj:
				if r, ok := classOf(x); ok {
					c.ArgRefs = append(c.ArgRefs, r)
				} else {
					c.ArgDynamic = true
				}
			case vUnk:
				c.ArgDynamic = true
			}
		}
	}
	m.addCall(c)
	if c.Callee != nil && loaders[c.Callee.String()] {
		m.nest(off, c.Callee.String(), args)
	}
	m.push(vObj{op: op, callee: fn, args: args})
}

// nest reads the bytes argument of a loader as a pickle of its own.
func (m *machine) nest(off int64, loader string, args value) {
	t, ok := args.(vTuple)
	if !ok || len(t) == 0 || m.depth >= m.lim.Depth {
		return
	}
	var src io.ReaderAt
	var n int64
	switch p := t[0].(type) {
	case vBytes:
		src, n = bytes.NewReader(p), int64(len(p))
	case vStr:
		src, n = strings.NewReader(string(p)), int64(len(p))
	case vBlob:
		src, n = io.NewSectionReader(m.src, p.off, p.n), p.n
	default:
		return
	}
	ns, _ := analyze(m.env, src, n, 0, m.depth+1)
	m.s.Nested = append(m.s.Nested, Nested{CallOffset: off, Loader: loader, Stream: ns})
}

func rootGlobal(v value, d int) *Ref {
	if d > maxRootDepth {
		return nil
	}
	switch x := v.(type) {
	case vGlobal:
		r := x.ref
		return &r
	case vObj:
		return rootGlobal(x.callee, d+1)
	}
	return nil
}

func (m *machine) render(v value) string {
	var sb strings.Builder
	m.renderTo(&sb, v, 0)
	s := sb.String()
	if len(s) > m.lim.Render {
		s = s[:m.lim.Render] + "..."
	}
	return s
}

func (m *machine) renderTo(sb *strings.Builder, v value, d int) {
	if d > maxRenderDepth || sb.Len() > m.lim.Render {
		sb.WriteString("...")
		return
	}
	switch x := v.(type) {
	case vStr:
		s := string(x)
		if len(s) > maxRenderString {
			s = s[:maxRenderString] + "..."
		}
		sb.WriteString(strconv.Quote(s))
	case vBytes:
		fmt.Fprintf(sb, "bytes[%d]", len(x))
	case vBlob:
		fmt.Fprintf(sb, "bytes[%d]", x.n)
	case vInt:
		sb.WriteString(string(x))
	case vFloat:
		sb.WriteString(strconv.FormatFloat(float64(x), 'g', -1, 64))
	case vNone:
		sb.WriteString("None")
	case vBool:
		sb.WriteString(strconv.FormatBool(bool(x)))
	case vTuple:
		sb.WriteString("(")
		for i, it := range x {
			if i > 0 {
				sb.WriteString(", ")
			}
			m.renderTo(sb, it, d+1)
			if sb.Len() > m.lim.Render {
				break
			}
		}
		sb.WriteString(")")
	case *vList:
		fmt.Fprintf(sb, "list[%d]", len(x.items))
	case *vDict:
		fmt.Fprintf(sb, "dict[%d]", x.n)
	case *vSet:
		fmt.Fprintf(sb, "set[%d]", x.n)
	case vPers:
		sb.WriteString("persid")
		m.renderTo(sb, x.pid, d+1)
	case vUnk:
		sb.WriteString("<" + string(x) + ">")
	case vGlobal:
		if x.dynamic {
			sb.WriteString("<dynamic " + x.ref.String() + ">")
		} else {
			sb.WriteString(x.ref.String())
		}
	case vObj:
		m.renderTo(sb, x.callee, d+1)
		m.renderTo(sb, x.args, d+1)
	case nil:
		sb.WriteString("<nil>")
	default:
		fmt.Fprintf(sb, "<%T>", v)
	}
}

func decodeLong(b []byte) string {
	if len(b) == 0 {
		return "0"
	}
	be := make([]byte, len(b))
	for i := range b {
		be[len(b)-1-i] = b[i]
	}
	n := new(big.Int).SetBytes(be)
	if b[len(b)-1]&0x80 != 0 {
		n.Sub(n, new(big.Int).Lsh(big.NewInt(1), uint(8*len(b))))
	}
	return n.String()
}

// unquote reads the quoted argument of a protocol 0 STRING.
func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '\'' || s[0] == '"') && s[len(s)-1] == s[0] {
		inner := s[1 : len(s)-1]
		if u, err := strconv.Unquote("\"" + strings.ReplaceAll(inner, "\"", "\\\"") + "\""); err == nil {
			return u
		}
		return inner
	}
	return s
}
