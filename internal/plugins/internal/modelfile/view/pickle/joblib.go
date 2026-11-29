package pickle

import (
	"fmt"
	"math/bits"
	"strconv"
)

// skipJoblibArray reads the array that follows the BUILD of a joblib
// NumpyArrayWrapper, as the NumpyUnpickler of joblib does. The raw bytes
// of the array, or a pickle of its own for an object dtype, follow the
// opcode. Without the skip the stream looks broken after the BUILD, and
// the calls after the array stay hidden.
func (m *machine) skipJoblibArray(off int64, state value) error {
	d, ok := state.(*vDict)
	if !ok {
		return fmt.Errorf("the state of a joblib array at %d is not a dict", off)
	}
	kv := map[string]value{}
	for i := 0; i+1 < len(d.items); i += 2 {
		if k, ok := d.items[i].(vStr); ok {
			kv[string(k)] = d.items[i+1]
		}
	}
	code, size := dtypeOf(kv["dtype"])
	if code == 'O' {
		ns, _ := analyze(m.env, m.src, m.c.size, m.c.pos, m.depth+1)
		m.s.Nested = append(m.s.Nested, Nested{CallOffset: off, Loader: "joblib.object_array", Stream: ns})
		if !ns.Complete {
			return fmt.Errorf("the pickle of a joblib object array at %d breaks: %w", ns.Offset, ns.Err)
		}
		return m.c.skip(ns.End - m.c.pos)
	}
	if size == 0 {
		return fmt.Errorf("a joblib array at %d has a dtype that the view does not know", off)
	}
	count := uint64(1)
	if shape, ok := kv["shape"].(vTuple); ok {
		for _, s := range shape {
			i, _ := s.(vInt)
			n, err := strconv.ParseUint(string(i), 10, 64)
			if err != nil {
				return fmt.Errorf("a joblib array at %d has a shape that is not a count", off)
			}
			hi, lo := bits.Mul64(count, n)
			if hi != 0 {
				return fmt.Errorf("a joblib array at %d claims more bytes than a file can hold", off)
			}
			count = lo
		}
	}
	if _, ok := kv["numpy_array_alignment_bytes"]; ok {
		pad, err := m.c.uint(1)
		if err != nil {
			return err
		}
		if err := m.c.skip(int64(pad)); err != nil {
			return err
		}
	}
	hi, n := bits.Mul64(count, size)
	if hi != 0 || n > uint64(m.c.left()) {
		return fmt.Errorf("the stream ends at %d: a joblib array of %d items of %d bytes runs past it", m.c.pos, count, size)
	}
	return m.c.skip(int64(n))
}

// dtypeOf reads numpy.dtype(<code>, ...) that a REDUCE built. It returns
// the kind code and the size of one item.
func dtypeOf(v value) (byte, uint64) {
	o, ok := v.(vObj)
	if !ok {
		return 0, 0
	}
	t, ok := o.args.(vTuple)
	if !ok || len(t) == 0 {
		return 0, 0
	}
	s, ok := t[0].(vStr)
	if !ok || len(s) == 0 {
		return 0, 0
	}
	code := s[0]
	n, _ := strconv.ParseUint(string(s[1:]), 10, 64)
	switch code {
	case 'O':
		return 'O', 8
	case 'U':
		return code, 4 * n
	case 'b':
		n = max(n, 1)
	}
	return code, n
}
