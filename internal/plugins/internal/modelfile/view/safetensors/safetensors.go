// Package safetensors is the strict view of the header of a safetensors
// file: the tensors with their data offsets, the __metadata__ strings, and
// the bytes that no tensor covers. It reads the 8-byte length and the JSON
// header only, never the tensor data.
package safetensors

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
)

// MetadataKey is the key of the free-form string map of the header.
const MetadataKey = "__metadata__"

// Tensor is one tensor of the header. Begin and End are offsets from the
// start of the data.
type Tensor struct {
	Name       string
	DType      string
	Shape      []uint64
	Begin, End uint64
}

// File is the view of a safetensors file. Offsets of regions are absolute
// in the file.
type File struct {
	// HeaderLen is the length of the JSON header.
	HeaderLen uint64
	// DataStart is the start of the tensor data, 8 + HeaderLen.
	DataStart int64
	Size      int64
	// Tensors are in the order of their data.
	Tensors  []Tensor
	Metadata map[string]string
	// MetadataSize is the length of the JSON of __metadata__.
	MetadataSize int
	// Gaps are the regions between tensors that no tensor covers.
	Gaps []view.Region
	// Overlaps are the tensors whose data starts inside the data of
	// another tensor.
	Overlaps []string
	// Trailing is the region after the last tensor.
	Trailing view.Region
	// Duplicates are the keys that the header holds twice. Two JSON
	// parsers can take different values for them.
	Duplicates []string
}

var v = view.New("safetensors", func(p *artifact.Part) bool { return p.Format == artifact.FormatSafetensors }, Parse)

// Of returns the safetensors view of a part.
func Of(s *view.Session, p *artifact.Part) (*File, error) { return v.Of(s, p) }

func fail(off int64, limit bool, format string, args ...any) error {
	return &view.FormatError{Format: "safetensors", Offset: off, Reason: fmt.Sprintf(format, args...), Limit: limit}
}

// bits is the size of one item of each dtype of the safetensors format,
// as the reference library 0.8.0 lists them.
var bits = map[string]uint64{
	"BOOL": 8, "U8": 8, "I8": 8, "F8_E5M2": 8, "F8_E4M3": 8, "F8_E8M0": 8, "F8_E5M2FNUZ": 8, "F8_E4M3FNUZ": 8,
	"I16": 16, "U16": 16, "F16": 16, "BF16": 16,
	"I32": 32, "U32": 32, "F32": 32, "C64": 64,
	"I64": 64, "U64": 64, "F64": 64,
	"F4": 4, "F6_E2M3": 6, "F6_E3M2": 6,
}

// Parse reads the header of a safetensors file. A header that breaks the
// format or the limit gives a *view.FormatError.
func Parse(b *artifact.Blob) (*File, error) {
	var head [8]byte
	if _, err := b.ReadAt(head[:], 0); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fail(0, false, "the file has %d bytes, too few for the header length", b.Size())
		}
		return nil, err
	}
	n := binary.LittleEndian.Uint64(head[:])
	f := &File{HeaderLen: n, Size: b.Size()}
	switch {
	case n > artifact.MaxSafetensorsHeader:
		return nil, fail(0, true, "the header length %d is over the limit of %d", n, artifact.MaxSafetensorsHeader)
	case n > uint64(b.Size()-8):
		return nil, fail(0, false, "the header length %d runs past the end of the file", n)
	}
	f.DataStart = 8 + int64(n)
	raw, err := b.Section(8, int64(n)).Bytes(artifact.MaxSafetensorsHeader)
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(raw, []byte("{")) {
		return nil, fail(8, false, "the header does not start with {")
	}
	entries, err := f.entries(raw)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.key == MetadataKey {
			if err := f.metadata(e.raw); err != nil {
				return nil, err
			}
			continue
		}
		t, err := tensor(e.key, e.raw)
		if err != nil {
			return nil, err
		}
		f.Tensors = append(f.Tensors, t)
	}
	return f, f.layout()
}

type entry struct {
	key string
	raw json.RawMessage
}

// entries reads the keys of the header object in order, so that a key
// that the header holds twice is not lost.
func (f *File) entries(raw []byte) ([]entry, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	bad := func(err error) error {
		return fail(8+dec.InputOffset(), false, "the header is not a JSON object: %v", err)
	}
	if _, err := dec.Token(); err != nil {
		return nil, bad(err)
	}
	seen := map[string]bool{}
	var out []entry
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, bad(err)
		}
		key, _ := tok.(string)
		var e json.RawMessage
		if err := dec.Decode(&e); err != nil {
			return nil, bad(err)
		}
		if seen[key] {
			f.Duplicates = append(f.Duplicates, key)
		}
		seen[key] = true
		out = append(out, entry{key, e})
	}
	if _, err := dec.Token(); err != nil {
		return nil, bad(err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fail(8+dec.InputOffset(), false, "the header has data after its JSON object")
	}
	return out, nil
}

func (f *File) metadata(raw json.RawMessage) error {
	f.MetadataSize = len(raw)
	if err := json.Unmarshal(raw, &f.Metadata); err != nil {
		return fail(8, false, "%s is not a map of strings: %v", MetadataKey, err)
	}
	return nil
}

func tensor(name string, raw json.RawMessage) (Tensor, error) {
	var x struct {
		DType   string   `json:"dtype"`
		Shape   []uint64 `json:"shape"`
		Offsets []uint64 `json:"data_offsets"`
	}
	if err := json.Unmarshal(raw, &x); err != nil {
		return Tensor{}, fail(8, false, "tensor %q is not a dtype, a shape and data offsets: %v", name, err)
	}
	if len(x.Offsets) != 2 || x.Offsets[0] > x.Offsets[1] {
		return Tensor{}, fail(8, false, "tensor %q has the data offsets %v", name, x.Offsets)
	}
	t := Tensor{Name: name, DType: x.DType, Shape: x.Shape, Begin: x.Offsets[0], End: x.Offsets[1]}
	w, ok := bits[x.DType]
	if !ok {
		return t, fail(8, false, "tensor %q has the unknown dtype %q", name, x.DType)
	}
	items := uint64(1)
	for _, d := range x.Shape {
		if d != 0 && items > math.MaxUint64/d {
			return t, fail(8, false, "tensor %q has a shape over 2^64 items", name)
		}
		items *= d
	}
	if items > math.MaxUint64/w || items*w%8 != 0 || items*w/8 != t.End-t.Begin {
		return t, fail(8, false, "tensor %q has %d bytes of data, not the %d items of its shape", name, t.End-t.Begin, items)
	}
	return t, nil
}

// layout checks that the tensors fit in the data, and finds the gaps, the
// overlaps and the trailing bytes. A strict loader takes only data that
// the tensors cover exactly, so any other byte is room for a payload.
func (f *File) layout() error {
	// The reference library orders the tensors by start and then by end,
	// so an empty tensor comes before a tensor with data at the same start.
	slices.SortStableFunc(f.Tensors, func(a, b Tensor) int {
		return cmp.Or(cmp.Compare(a.Begin, b.Begin), cmp.Compare(a.End, b.End))
	})
	room := uint64(f.Size - f.DataStart)
	cursor := uint64(0)
	for _, t := range f.Tensors {
		if t.End > room {
			return fail(f.DataStart, false, "the data of tensor %q ends past the end of the file", t.Name)
		}
		switch {
		case t.Begin < cursor:
			f.Overlaps = append(f.Overlaps, t.Name)
		case t.Begin > cursor:
			f.Gaps = append(f.Gaps, view.Region{Offset: f.DataStart + int64(cursor), Len: int64(t.Begin - cursor)})
		}
		cursor = max(cursor, t.End)
	}
	f.Trailing = view.Region{Offset: f.DataStart + int64(cursor), Len: int64(room - cursor)}
	return nil
}
