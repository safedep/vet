// Package gguf is the strict view of the header of a GGUF file: each key
// with its value and offset, the tensor table, where the tensor data ends,
// the bytes after it, and the layout faults that a loader rejects or reads
// in its own way. It reads the header only, never the tensor data.
package gguf

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
)

// ValueType is the type of a GGUF metadata value.
type ValueType uint32

const (
	TypeUint8 ValueType = iota
	TypeInt8
	TypeUint16
	TypeInt16
	TypeUint32
	TypeInt32
	TypeFloat32
	TypeBool
	TypeString
	TypeArray
	TypeUint64
	TypeInt64
	TypeFloat64
)

var typeNames = []string{"uint8", "int8", "uint16", "int16", "uint32", "int32", "float32", "bool", "string", "array", "uint64", "int64", "float64"}

func (t ValueType) String() string {
	if int(t) < len(typeNames) {
		return typeNames[t]
	}
	return fmt.Sprintf("type %d", uint32(t))
}

// The reference limits of the view. A header over a limit stops the read
// with a FormatError that has Limit set. Each limit sits far above the real
// models that the research measured (28 files, 84 MB to 50 GB).
const (
	maxKVs       = 1 << 16
	maxTensors   = 1 << 20
	maxKey       = 1 << 16
	maxString    = 64 << 20
	maxArray     = 1 << 24
	maxDims      = 8
	maxAlignment = 1 << 20
	// keepString is the longest string value that the view keeps in
	// memory. A longer one keeps only its offset and length.
	keepString = 1 << 20
	// bufSize is the size of one read of the header.
	bufSize = 256 << 10
)

const defaultAlignment = 32

// ChatTemplateKey is the key of the default chat template. A named chat
// template has the key ChatTemplateKey + "." + name.
const ChatTemplateKey = "tokenizer.chat_template"

// KV is one metadata key.
type KV struct {
	Key  string
	Type ValueType
	// Offset is the offset of the value in the file. For a string it is
	// the first byte of the text, after the length. For an array it is the
	// first item.
	Offset int64
	// Len is the byte length of a string, or the count of an array.
	Len      uint64
	ElemType ValueType
	// Str is a string value of at most 1 MiB.
	Str string
	// Bits is a scalar value as its little-endian bits.
	Bits uint64
}

// Tensor is one entry of the tensor table.
type Tensor struct {
	Name string
	Dims []uint64
	Type uint32
	// Offset is the start of the data, from DataStart.
	Offset uint64
	Size   uint64
}

// Duplicate is a key or a tensor name that the header holds twice. Two
// loaders can take different values for it.
type Duplicate struct {
	Name string
	// Tensor marks a tensor name, not a metadata key.
	Tensor bool
	Offset int64
}

// File is the view of a GGUF file. Offsets are absolute in the file.
type File struct {
	Version   uint32
	KVs       []KV
	Tensors   []Tensor
	Alignment uint64
	// HeaderEnd is the end of the tensor table.
	HeaderEnd int64
	// DataStart is HeaderEnd rounded up to the alignment.
	DataStart int64
	// DataEnd is the end of the farthest tensor.
	DataEnd int64
	Size    int64
	// Gaps are the regions between tensors that no tensor covers and that
	// the alignment does not need.
	Gaps []view.Region
	// Overlaps are the tensors whose data starts inside the data of
	// another tensor.
	Overlaps []string
	// Unaligned are the tensors whose offset is not a multiple of the
	// alignment.
	Unaligned  []string
	Duplicates []Duplicate
}

// Get returns the first value of a key.
func (f *File) Get(key string) (KV, bool) {
	i := slices.IndexFunc(f.KVs, func(kv KV) bool { return kv.Key == key })
	if i < 0 {
		return KV{}, false
	}
	return f.KVs[i], true
}

// ChatTemplates returns the string keys that hold a chat template, in the
// order of the header.
func (f *File) ChatTemplates() []KV {
	return f.templateKeys(func(t ValueType) bool { return t == TypeString })
}

// MistypedTemplates returns the chat template keys whose value is not a
// string, such as an array of strings. vet does not read such a value as
// a template, and a loader that does would render text that no check saw.
func (f *File) MistypedTemplates() []KV {
	return f.templateKeys(func(t ValueType) bool { return t != TypeString })
}

func (f *File) templateKeys(keep func(ValueType) bool) []KV {
	var out []KV
	for _, kv := range f.KVs {
		if keep(kv.Type) && (kv.Key == ChatTemplateKey || strings.HasPrefix(kv.Key, ChatTemplateKey+".")) {
			out = append(out, kv)
		}
	}
	return out
}

// Trailing returns the region after the tensor data. A writer pads the
// last tensor to the alignment, so the region starts after that padding.
// Its length is 0 when the file ends at the data.
func (f *File) Trailing() view.Region {
	start := min(f.DataStart+int64(alignUp(uint64(f.DataEnd-f.DataStart), f.Alignment)), f.Size)
	return view.Region{Offset: start, Len: f.Size - start}
}

var v = view.New("gguf", func(p *artifact.Part) bool { return p.Format == artifact.FormatGGUF }, Parse)

// Of returns the GGUF view of a part.
func Of(s *view.Session, p *artifact.Part) (*File, error) { return v.Of(s, p) }

type reader struct {
	r    *bufio.Reader
	off  int64
	size int64
}

func (r *reader) fail(off int64, limit bool, format string, args ...any) error {
	return &view.FormatError{Format: "gguf", Offset: off, Reason: fmt.Sprintf(format, args...), Limit: limit}
}

// wrap turns an end of the file into a FormatError and keeps any other
// error, such as a budget error, as it is.
func (r *reader) wrap(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return r.fail(r.off, false, "the file ends inside the header")
	}
	return err
}

// need fails when the file has fewer than n bytes left, so the view never
// allocates or skips a length that the file claims and does not hold.
func (r *reader) need(n uint64, what string) error {
	if rest := uint64(r.size - r.off); n > rest {
		return r.fail(r.off, false, "%s of %d bytes runs past the end of the file", what, n)
	}
	return nil
}

func (r *reader) read(p []byte) error {
	n, err := io.ReadFull(r.r, p)
	r.off += int64(n)
	return r.wrap(err)
}

func (r *reader) skip(n uint64) error {
	if err := r.need(n, "a value"); err != nil {
		return err
	}
	d, err := r.r.Discard(int(n))
	r.off += int64(d)
	return r.wrap(err)
}

func (r *reader) u32() (uint32, error) {
	var b [4]byte
	err := r.read(b[:])
	return binary.LittleEndian.Uint32(b[:]), err
}

func (r *reader) u64() (uint64, error) {
	var b [8]byte
	err := r.read(b[:])
	return binary.LittleEndian.Uint64(b[:]), err
}

// str reads a string of at most limit bytes.
func (r *reader) str(limit uint64, what string) (string, error) {
	n, err := r.u64()
	if err != nil {
		return "", err
	}
	if n > limit {
		return "", r.fail(r.off-8, true, "%s of %d bytes is over the limit of %d", what, n, limit)
	}
	if err := r.need(n, what); err != nil {
		return "", err
	}
	b := make([]byte, n)
	return string(b), r.read(b)
}

var scalarSize = map[ValueType]uint64{
	TypeUint8: 1, TypeInt8: 1, TypeBool: 1, TypeUint16: 2, TypeInt16: 2,
	TypeUint32: 4, TypeInt32: 4, TypeFloat32: 4, TypeUint64: 8, TypeInt64: 8, TypeFloat64: 8,
}

// Parse reads the header of a GGUF file. A header that breaks the format
// or a limit gives a *view.FormatError.
func Parse(b *artifact.Blob) (*File, error) {
	r := &reader{r: bufio.NewReaderSize(io.NewSectionReader(b, 0, b.Size()), bufSize), size: b.Size()}
	var magic [4]byte
	if err := r.read(magic[:]); err != nil {
		return nil, err
	}
	if string(magic[:]) != "GGUF" {
		return nil, r.fail(0, false, "the file does not start with the GGUF magic")
	}
	f := &File{Size: b.Size(), Alignment: defaultAlignment}
	var err error
	if f.Version, err = r.u32(); err != nil {
		return nil, err
	}
	if f.Version != 2 && f.Version != 3 {
		return nil, r.fail(4, false, "version %d is not 2 or 3", f.Version)
	}
	nt, err := r.u64()
	if err != nil {
		return nil, err
	}
	nkv, err := r.u64()
	if err != nil {
		return nil, err
	}
	if nt > maxTensors || nkv > maxKVs {
		return nil, r.fail(8, true, "the header declares %d tensors and %d keys, over the limits of %d and %d", nt, nkv, maxTensors, maxKVs)
	}
	if err := f.readKVs(r, nkv); err != nil {
		return nil, err
	}
	if err := f.readTensors(r, nt); err != nil {
		return nil, err
	}
	f.HeaderEnd = r.off
	f.DataStart = int64(alignUp(uint64(f.HeaderEnd), f.Alignment))
	return f, f.layout(r)
}

func (f *File) readKVs(r *reader, n uint64) error {
	seen := map[string]bool{}
	for range n {
		at := r.off
		key, err := r.str(maxKey, "a key")
		if err != nil {
			return err
		}
		kv, err := readValue(r, key)
		if err != nil {
			return err
		}
		if seen[key] {
			f.Duplicates = append(f.Duplicates, Duplicate{Name: key, Offset: at})
		}
		seen[key] = true
		f.KVs = append(f.KVs, kv)
		if key != "general.alignment" {
			continue
		}
		a := kv.Bits
		if kv.Type != TypeUint32 || a == 0 || a&(a-1) != 0 {
			return r.fail(kv.Offset, false, "general.alignment %d is not a power of two of type uint32", a)
		}
		if a > maxAlignment {
			return r.fail(kv.Offset, true, "general.alignment %d is over the limit of %d", a, maxAlignment)
		}
		f.Alignment = a
	}
	return nil
}

func readValue(r *reader, key string) (KV, error) {
	t, err := r.u32()
	if err != nil {
		return KV{}, err
	}
	kv := KV{Key: key, Type: ValueType(t), Offset: r.off}
	switch kv.Type {
	case TypeString:
		n, err := r.u64()
		if err != nil {
			return kv, err
		}
		if n > maxString {
			return kv, r.fail(r.off-8, true, "the string of key %s has %d bytes, over the limit of %d", key, n, maxString)
		}
		if err := r.need(n, "the string of key "+key); err != nil {
			return kv, err
		}
		kv.Offset, kv.Len = r.off, n
		if n > keepString {
			return kv, r.skip(n)
		}
		buf := make([]byte, n)
		err = r.read(buf)
		kv.Str = string(buf)
		return kv, err
	case TypeArray:
		et, err := r.u32()
		if err != nil {
			return kv, err
		}
		n, err := r.u64()
		if err != nil {
			return kv, err
		}
		if n > maxArray {
			return kv, r.fail(r.off-8, true, "the array of key %s has %d items, over the limit of %d", key, n, maxArray)
		}
		kv.ElemType, kv.Len, kv.Offset = ValueType(et), n, r.off
		return kv, skipArray(r, key, kv.ElemType, n)
	}
	sz, ok := scalarSize[kv.Type]
	if !ok {
		return kv, r.fail(kv.Offset-4, false, "key %s has the unknown value type %d", key, t)
	}
	var b [8]byte
	if err := r.read(b[:sz]); err != nil {
		return kv, err
	}
	kv.Bits = binary.LittleEndian.Uint64(b[:])
	if kv.Type == TypeBool && kv.Bits > 1 {
		return kv, r.fail(kv.Offset, false, "key %s has the bool value %d", key, kv.Bits)
	}
	return kv, nil
}

func skipArray(r *reader, key string, et ValueType, n uint64) error {
	if sz, ok := scalarSize[et]; ok {
		return r.skip(sz * n)
	}
	if et != TypeString {
		return r.fail(r.off, false, "the array of key %s has the item type %d", key, et)
	}
	for range n {
		l, err := r.u64()
		if err != nil {
			return err
		}
		if l > maxString {
			return r.fail(r.off-8, true, "a string in the array of key %s has %d bytes, over the limit of %d", key, l, maxString)
		}
		if err := r.skip(l); err != nil {
			return err
		}
	}
	return nil
}

func (f *File) readTensors(r *reader, n uint64) error {
	seen := map[string]bool{}
	for range n {
		at := r.off
		name, err := r.str(maxKey, "a tensor name")
		if err != nil {
			return err
		}
		t, err := readTensor(r, name)
		if err != nil {
			return err
		}
		if seen[name] {
			f.Duplicates = append(f.Duplicates, Duplicate{Name: name, Tensor: true, Offset: at})
		}
		seen[name] = true
		f.Tensors = append(f.Tensors, t)
	}
	return nil
}

func readTensor(r *reader, name string) (Tensor, error) {
	t := Tensor{Name: name}
	nd, err := r.u32()
	if err != nil {
		return t, err
	}
	if nd == 0 || nd > maxDims {
		return t, r.fail(r.off-4, false, "tensor %s has %d dimensions", name, nd)
	}
	elems := uint64(1)
	for range nd {
		d, err := r.u64()
		if err != nil {
			return t, err
		}
		if d == 0 || elems > math.MaxUint64/d {
			return t, r.fail(r.off-8, false, "tensor %s has the dimension %d", name, d)
		}
		elems *= d
		t.Dims = append(t.Dims, d)
	}
	if t.Type, err = r.u32(); err != nil {
		return t, err
	}
	if t.Offset, err = r.u64(); err != nil {
		return t, err
	}
	bs, ok := blockSize[t.Type]
	if !ok {
		return t, r.fail(r.off-12, false, "tensor %s has the unknown ggml type %d", name, t.Type)
	}
	if t.Dims[0]%bs.elems != 0 {
		return t, r.fail(r.off-12, false, "tensor %s has a row of %d items, not a multiple of the block of %d", name, t.Dims[0], bs.elems)
	}
	blocks := elems / bs.elems
	if blocks > math.MaxUint64/bs.bytes {
		return t, r.fail(r.off-12, false, "tensor %s has a size over 2^64 bytes", name)
	}
	t.Size = blocks * bs.bytes
	return t, nil
}

// layout finds where the data ends, and the gaps, overlaps and unaligned
// tensors. A writer pads each tensor to the alignment, so a gap is only
// the bytes past that padding.
func (f *File) layout(r *reader) error {
	ts := slices.Clone(f.Tensors)
	slices.SortStableFunc(ts, func(a, b Tensor) int { return cmpU64(a.Offset, b.Offset) })
	room := uint64(f.Size - min(f.DataStart, f.Size))
	cursor := uint64(0)
	for _, t := range ts {
		if t.Offset > room || t.Size > room-t.Offset {
			return r.fail(f.DataStart, false, "the data of tensor %s ends past the end of the file", t.Name)
		}
		if t.Offset%f.Alignment != 0 {
			f.Unaligned = append(f.Unaligned, t.Name)
		}
		switch want := alignUp(cursor, f.Alignment); {
		case t.Offset < cursor:
			f.Overlaps = append(f.Overlaps, t.Name)
		case t.Offset > want:
			f.Gaps = append(f.Gaps, view.Region{Offset: f.DataStart + int64(want), Len: int64(t.Offset - want)})
		}
		cursor = max(cursor, t.Offset+t.Size)
	}
	f.DataEnd = f.DataStart + int64(cursor)
	return nil
}

func cmpU64(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// alignUp rounds x up to a multiple of a, a power of two. x is at most
// the size of a file, so it does not overflow.
func alignUp(x, a uint64) uint64 { return (x + a - 1) &^ (a - 1) }

type block struct{ elems, bytes uint64 }

// blockSize maps a ggml type to the items and the bytes of one block, from
// ggml.c. A type that ggml removed, or that vet does not know, stops the
// read, because vet cannot find where the data ends.
var blockSize = map[uint32]block{
	0: {1, 4}, 1: {1, 2}, 2: {32, 18}, 3: {32, 20}, 6: {32, 22}, 7: {32, 24}, 8: {32, 34}, 9: {32, 36},
	10: {256, 84}, 11: {256, 110}, 12: {256, 144}, 13: {256, 176}, 14: {256, 210}, 15: {256, 292},
	16: {256, 66}, 17: {256, 74}, 18: {256, 98}, 19: {256, 50}, 20: {32, 18}, 21: {256, 110},
	22: {256, 82}, 23: {256, 136}, 24: {1, 1}, 25: {1, 2}, 26: {1, 4}, 27: {1, 8}, 28: {1, 8},
	29: {256, 56}, 30: {1, 2}, 34: {256, 54}, 35: {256, 66}, 39: {32, 17},
}
