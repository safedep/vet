// Package pickle is the view of a pickle stream. It reads the opcodes and
// simulates the stack and the memo of the unpickler, so it reports each
// global that the stream imports and each call that it makes, with the
// offset. It never imports and never calls anything, and it never
// allocates a length that the stream claims.
package pickle

import (
	"bytes"
	"io"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
)

// Each record framing has its own view, because a view parses from the
// bytes of a part and only the part knows its dialect.
var (
	plain    = newView("pickle", "", nil)
	storages = newView("pickle-torch-storages", artifact.DialectTorchStorages, &storageFraming)
	tensors  = newView("pickle-torch-tensors", artifact.DialectTorchTensors, &tensorFraming)
)

func newView(name string, d artifact.Dialect, f *framing) *view.View[*Analysis] {
	applies := func(p *artifact.Part) bool { return p.Format == artifact.FormatPickle && p.Dialect == d }
	return view.New(name, applies, func(b *artifact.Blob) (*Analysis, error) {
		if f == nil {
			return Analyze(b, b.Size(), DefaultLimits), nil
		}
		return analyzeFramed(b, b.Size(), DefaultLimits, f), nil
	})
}

// Of returns the pickle view of a part.
func Of(s *view.Session, p *artifact.Part) (*Analysis, error) {
	switch p.Dialect {
	case artifact.DialectTorchStorages:
		return storages.Of(s, p)
	case artifact.DialectTorchTensors:
		return tensors.Of(s, p)
	}
	return plain.Of(s, p)
}

// Ref names a global as find_class gets it, after the fix_imports mapping
// of protocols 0 to 2. Name can hold dots, because protocol 4 walks the
// attributes of the module.
type Ref struct {
	Module string
	Name   string
}

func (r Ref) String() string { return r.Module + "." + r.Name }

// Import is one global that the stream resolves.
type Import struct {
	Ref
	// RawModule is the module in the stream when fix_imports changed it.
	RawModule string
	Op        string
	Offset    int64
	// Dynamic marks a global that the stream builds at load time: a
	// STACK_GLOBAL with operands that are not constant strings, or an
	// extension registry code.
	Dynamic bool
	Origin  string
	// Count is how many times the stream resolves the global.
	Count int
}

// Call is one call that the unpickler makes.
type Call struct {
	Op     string
	Offset int64
	// Callee is the global that the stream calls, when it calls a global.
	Callee *Ref
	// Indirect shows a callee that is not a global, such as the result of
	// getattr. Root is the global at the start of that expression.
	Indirect string
	Root     *Ref
	Args     string
	// ArgRefs are the globals and the classes of the objects in the top
	// level arguments. ArgStrs are their string constants.
	ArgRefs []Ref
	ArgStrs []string
	// ArgDynamic marks a top level argument that is the result of a call,
	// or a value that vet cannot see.
	ArgDynamic bool
	// Count is how many calls of the same shape the stream makes.
	Count int
}

// Nested is a pickle in the bytes that a known loader reads.
type Nested struct {
	CallOffset int64
	Loader     string
	Stream     *Stream
}

// Stream is one pickle, from its first opcode to STOP.
type Stream struct {
	Offset   int64
	End      int64
	Protocol int
	// Complete is a stream that ends at STOP. Err says why a stream that
	// is not complete stopped. A stream that breaks keeps the imports and
	// the calls before the break, because the unpickler runs them first.
	Complete bool
	Err      error
	Opcodes  int
	Imports  []Import
	Calls    []Call
	Nested   []Nested
	PersIDs  int
	// Truncated marks a stream with more distinct imports or calls than
	// the view keeps.
	Truncated bool
}

// Analysis is the pickles of a part: zero or more streams one after the
// other, then the bytes that are not a pickle.
type Analysis struct {
	Streams []*Stream
	// Legacy marks the legacy format of torch.save: five streams, then
	// the raw bytes of the storages. torch.load unpickles only the five
	// streams, so the rest is not trailing data.
	Legacy         bool
	TrailingOffset int64
	TrailingBytes  int64
	// Problem says why the view stopped before the end of the record
	// framing of a member of a legacy torch tar. vet did not check the
	// records after it, so the part is partly checked.
	Problem error
}

// Limits bound the work on a hostile stream.
type Limits struct {
	Opcodes int
	// Depth is the deepest nested pickle that the view reads.
	Depth   int
	Streams int
	// Render is the longest text of a value in a record.
	Render int
	// Values is the most values on the stack, the mark stack and the memo.
	Values int
	// Records is the most distinct imports and calls of one stream.
	Records int
	// Held is the most literal bytes that the view holds in memory over
	// all streams. A literal over the limit, or over InlineMax, is
	// skipped by its offset.
	Held int64
}

// DefaultLimits are the limits of the pickle view.
var DefaultLimits = Limits{Opcodes: 50_000_000, Depth: 3, Streams: 16, Render: 160, Values: 1 << 20, Records: 1 << 14, Held: 64 << 20}

// InlineMax is the longest literal that the view reads into memory.
const InlineMax = 1 << 20

// legacyMagic is the first stream of a legacy torch.save file, the
// number 0x1950a86a20f9469cfc6c.
const legacyMagic = "119547037146038801333356"

// legacyStreams is the count of streams that torch.load unpickles from a
// legacy file.
const legacyStreams = 5

// Analyze reads the consecutive pickles of r. It stops at the first
// stream that does not parse, or at bytes that do not start a pickle.
func Analyze(r io.ReaderAt, size int64, lim Limits) *Analysis {
	a := &Analysis{}
	e := &env{lim: lim}
	off := int64(0)
	for off < size && len(a.Streams) < lim.Streams {
		if len(a.Streams) > 0 {
			head := make([]byte, 2)
			n, _ := r.ReadAt(head, off)
			if !startsPickle(head[:n]) {
				break
			}
		}
		s, result := analyze(e, r, size, off, 0)
		a.Streams = append(a.Streams, s)
		off = s.End
		if !s.Complete {
			break
		}
		if len(a.Streams) == 1 && result == vInt(legacyMagic) {
			a.Legacy = true
		}
		if a.Legacy && len(a.Streams) == legacyStreams {
			return a
		}
	}
	if off < size {
		a.TrailingOffset, a.TrailingBytes = off, size-off
	}
	return a
}

// AnalyzeBytes reads the consecutive pickles of data.
func AnalyzeBytes(data []byte, lim Limits) *Analysis {
	return Analyze(bytes.NewReader(data), int64(len(data)), lim)
}

// startsPickle reports whether b can start a pickle stream.
func startsPickle(b []byte) bool {
	if len(b) >= 2 && b[0] == opProto && b[1] <= 5 {
		return true
	}
	if len(b) == 0 {
		return false
	}
	switch b[0] {
	case opMark, opEmptyList, opEmptyDict, opEmptyTuple, opGlobal, opNone, opBinInt1, opBinInt, opBinInt2,
		opInt, opLong, opString, opUnicode, opBinUnicode, opShortBinString, opBinString:
		return true
	}
	return false
}
