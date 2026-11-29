package checktest

import (
	"bytes"
	"cmp"
	"encoding/binary"
)

// GGUFKV is one metadata key of a synthetic GGUF file. Value is the raw
// encoded value after the type.
type GGUFKV struct {
	Key   string
	Type  uint32
	Value []byte
}

// GGUFTensor is one entry of the tensor table of a synthetic GGUF file.
type GGUFTensor struct {
	Name   string
	Dims   []uint64
	Type   uint32
	Offset uint64
	// Bytes is the size of the data that the builder writes for it.
	Bytes uint64
}

// GGUF builds a synthetic GGUF file. The zero value is an empty version 3
// file with the default alignment of 32.
type GGUF struct {
	Version   uint32
	Alignment uint64
	KVs       []GGUFKV
	Tensors   []GGUFTensor
	// Trailing are the bytes after the padded tensor data.
	Trailing []byte
}

// Str adds a string key.
func (g *GGUF) Str(key, s string) *GGUF {
	g.KVs = append(g.KVs, GGUFKV{Key: key, Type: 8, Value: ggufStr(s)})
	return g
}

// U32 adds a uint32 key.
func (g *GGUF) U32(key string, v uint32) *GGUF {
	g.KVs = append(g.KVs, GGUFKV{Key: key, Type: 4, Value: binary.LittleEndian.AppendUint32(nil, v)})
	return g
}

// Strs adds an array of strings.
func (g *GGUF) Strs(key string, items ...string) *GGUF {
	v := binary.LittleEndian.AppendUint32(nil, 8)
	v = binary.LittleEndian.AppendUint64(v, uint64(len(items)))
	for _, s := range items {
		v = append(v, ggufStr(s)...)
	}
	g.KVs = append(g.KVs, GGUFKV{Key: key, Type: 9, Value: v})
	return g
}

// F32 adds an F32 tensor of n items at the offset from the data start.
func (g *GGUF) F32(name string, n, off uint64) *GGUF {
	g.Tensors = append(g.Tensors, GGUFTensor{Name: name, Dims: []uint64{n}, Type: 0, Offset: off, Bytes: 4 * n})
	return g
}

// Bytes returns the file: the header, the padding, the tensor data padded
// to the alignment, and the trailing bytes.
func (g *GGUF) Bytes() []byte {
	var b bytes.Buffer
	w := func(v any) {
		if err := binary.Write(&b, binary.LittleEndian, v); err != nil {
			panic(err)
		}
	}
	b.WriteString("GGUF")
	w(cmp.Or(g.Version, 3))
	w(uint64(len(g.Tensors)))
	w(uint64(len(g.KVs)))
	for _, kv := range g.KVs {
		b.Write(ggufStr(kv.Key))
		w(kv.Type)
		b.Write(kv.Value)
	}
	for _, t := range g.Tensors {
		b.Write(ggufStr(t.Name))
		w(uint32(len(t.Dims)))
		for _, d := range t.Dims {
			w(d)
		}
		w(t.Type)
		w(t.Offset)
	}
	align := cmp.Or(g.Alignment, 32)
	pad := func() {
		for uint64(b.Len())%align != 0 {
			b.WriteByte(0)
		}
	}
	pad()
	end := uint64(0)
	for _, t := range g.Tensors {
		end = max(end, t.Offset+t.Bytes)
	}
	b.Write(make([]byte, end))
	pad()
	b.Write(g.Trailing)
	return b.Bytes()
}

func ggufStr(s string) []byte {
	return append(binary.LittleEndian.AppendUint64(nil, uint64(len(s))), s...)
}
