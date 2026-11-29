package pickle

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
)

// u is SHORT_BINUNICODE of s.
func u(s string) string { return "\x8c" + string([]byte{byte(len(s))}) + s }

func cat(parts ...string) []byte { return []byte(strings.Join(parts, "")) }

const (
	p2  = "\x80\x02"
	p4  = "\x80\x04"
	mal = p2 + "cos\nsystem\nX\x02\x00\x00\x00id\x85R."
)

func refs(s *Stream) []string {
	var out []string
	for _, i := range s.Imports {
		out = append(out, i.String())
	}
	return out
}

func TestImportsAndCalls(t *testing.T) {
	cases := []struct {
		name     string
		data     []byte
		imports  []string
		dynamic  bool
		complete bool
	}{
		{"GLOBAL and REDUCE", []byte(mal), []string{"os.system"}, false, true},
		{"protocol 0 INST", []byte("(S'echo pwned'\nios\nsystem\n."), []string{"os.system"}, false, true},
		{"OBJ", []byte("(cos\nsystem\nS'echo pwned'\no."), []string{"os.system"}, false, true},
		{"fix_imports maps __builtin__", []byte("c__builtin__\neval\n(S'1+1'\ntR."), []string{"builtins.eval"}, false, true},
		{"protocol 3 keeps the module", []byte("\x80\x03c__builtin__\neval\n."), []string{"__builtin__.eval"}, false, true},
		{"STACK_GLOBAL from the memo", cat(p4, u("os"), "\x94", u("torch"), "0", u("system"), "\x94", "0", "h\x00h\x01\x93", u("x"), "\x85R."), []string{"os.system"}, false, true},
		{"memo slot written twice", cat(p4, u("torch"), "q\x00", u("os"), "q\x00", "00", "h\x00", u("system"), "\x93", u("x"), "\x85R."), []string{"os.system"}, false, true},
		{"module from a call", cat(p4, u("_codecs"), u("encode"), "\x93", u("bf"), u("rot13"), "\x86R", u("system"), "\x93", u("x"), "\x85R."), []string{"_codecs.encode", `_codecs.encode("bf", "rot13")."system"`}, true, true},
		{"extension registry", []byte("\x80\x02\x82\x01U\x02id\x85R."), []string{"<copyreg-extension>.1"}, true, true},
		{"a break after REDUCE keeps the import", cat(p4, u("os"), u("system"), "\x93", u("x"), "\x85R", "X\xff\xff\xff\x7f"), []string{"os.system"}, false, false},
		{"no STOP", cat(p4, u("os"), u("system"), "\x93", u("x"), "\x85R"), []string{"os.system"}, false, false},
		{"dotted name", cat(p4, u("torch"), u("os.system"), "\x93", u("x"), "\x85R."), []string{"torch.os.system"}, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := AnalyzeBytes(tc.data, DefaultLimits)
			require.NotEmpty(t, a.Streams)
			s := a.Streams[0]
			assert.Equal(t, tc.imports, refs(s))
			assert.Equal(t, tc.dynamic, s.Imports[len(s.Imports)-1].Dynamic)
			assert.Equal(t, tc.complete, s.Complete, s.Err)
		})
	}
}

func TestCallShape(t *testing.T) {
	data := cat(p4, u("builtins"), u("getattr"), "\x93\x94", "0",
		"h\x00", u("torch"), u("hub"), "\x93", u("download_url_to_file"), "\x86R",
		u("http://x/y"), u("/tmp/y"), "\x86R.")
	s := AnalyzeBytes(data, DefaultLimits).Streams[0]
	require.Len(t, s.Calls, 2)
	get := s.Calls[0]
	assert.Equal(t, "builtins.getattr", get.Callee.String())
	assert.Equal(t, []Ref{{"torch", "hub"}}, get.ArgRefs)
	assert.Equal(t, []string{"download_url_to_file"}, get.ArgStrs)
	fetched := s.Calls[1]
	assert.Nil(t, fetched.Callee)
	assert.Equal(t, "builtins.getattr", fetched.Root.String())
	assert.Equal(t, []string{"http://x/y", "/tmp/y"}, fetched.ArgStrs)
	assert.Equal(t, `builtins.getattr(torch.hub, "download_url_to_file")`, fetched.Indirect)
}

func TestStreams(t *testing.T) {
	two := AnalyzeBytes(cat(p2, "}q\x00.", mal), DefaultLimits)
	require.Len(t, two.Streams, 2)
	assert.Equal(t, []string{"os.system"}, refs(two.Streams[1]))
	assert.Equal(t, int64(6), two.Streams[1].Offset)

	trailing := AnalyzeBytes(cat(mal, "\x00\x01junk"), DefaultLimits)
	assert.Len(t, trailing.Streams, 1)
	assert.Equal(t, int64(len(mal)), trailing.TrailingOffset)
	assert.Equal(t, int64(6), trailing.TrailingBytes)
}

func TestLegacyTorch(t *testing.T) {
	magic := p2 + "\x8a\x0a\x6c\xfc\x9c\x46\xf9\x20\x6a\xa8\x50\x19."
	small := p2 + "K\x03."
	storage := make([]byte, 64)
	storage[0] = 'c'
	a := AnalyzeBytes(cat(magic, small, small, small, small, string(storage)), DefaultLimits)
	assert.True(t, a.Legacy)
	assert.Len(t, a.Streams, 5)
	assert.Zero(t, a.TrailingBytes, "the storage bytes after the five streams are not trailing data")
}

func TestNestedPickles(t *testing.T) {
	loads := AnalyzeBytes(cat(p4, u("pickle"), u("loads"), "\x93", "C", string([]byte{byte(len(mal))}), mal, "\x85R."), DefaultLimits)
	require.Len(t, loads.Streams[0].Nested, 1)
	n := loads.Streams[0].Nested[0]
	assert.Equal(t, "pickle.loads", n.Loader)
	assert.Equal(t, []string{"os.system"}, refs(n.Stream))
}

// joblibArray is the BUILD of a NumpyArrayWrapper of two float64 values.
const joblibArray = p2 + "cjoblib.numpy_pickle\nNumpyArrayWrapper\n)\x81}(U\x05shapeK\x02\x85U\x05orderU\x01CU\x05dtype" +
	"cnumpy\ndtype\nU\x02f8\x89\x88\x87RU\x0ballow_mmap\x89ub"

func TestJoblibArrays(t *testing.T) {
	inline := AnalyzeBytes(cat(joblibArray, strings.Repeat("\xff", 16), "0cos\nsystem\nU\x02id\x85R."), DefaultLimits)
	s := inline.Streams[0]
	assert.True(t, s.Complete, s.Err)
	assert.Contains(t, refs(s), "os.system", "the calls after an inline array count")

	object := strings.Replace(joblibArray, "U\x02f8", "U\x02O8", 1)
	obj := AnalyzeBytes(cat(object, mal, "0N."), DefaultLimits)
	s = obj.Streams[0]
	assert.True(t, s.Complete, s.Err)
	require.Len(t, s.Nested, 1)
	assert.Equal(t, "joblib.object_array", s.Nested[0].Loader)
	assert.Equal(t, []string{"os.system"}, refs(s.Nested[0].Stream))
}

func TestCallsOfOneShapeAreOneRecord(t *testing.T) {
	data := p2 + "ccollections\nOrderedDict\nq\x00" + strings.Repeat("h\x00)R0", 1000) + "N."
	s := AnalyzeBytes([]byte(data), DefaultLimits).Streams[0]
	require.Len(t, s.Calls, 1)
	assert.Equal(t, 1000, s.Calls[0].Count)
	require.Len(t, s.Imports, 1)
	assert.Equal(t, int64(2), s.Imports[0].Offset)
}

// binUnicode is BINUNICODE of s.
func binUnicode(s string) string {
	return "X" + string(binary.LittleEndian.AppendUint32(nil, uint32(len(s)))) + s
}

// TestLimits runs streams at each memory and work cap of the view and
// checks what the view then records. A cap that does not hold changes
// the record.
func TestLimits(t *testing.T) {
	var calls strings.Builder
	calls.WriteString(p2)
	for i := range 20 {
		calls.WriteString("cm\nf" + string(rune('a'+i)) + "\n)R0")
	}
	list := func(n int) string {
		return p2 + "cos\nsystem\n](" + strings.Repeat("K\x01", n) + "e\x85R."
	}
	long := func(n int) string {
		return p2 + "cos\nsystem\n\x8a" + string([]byte{byte(n)}) + strings.Repeat("\x01", n) + "\x85R."
	}
	chain := func(n int) string {
		return p2 + "ccollections\nOrderedDict\n" + strings.Repeat(")R", n) + "."
	}
	lastCall := func(s *Stream) Call {
		require.NotEmpty(t, s.Calls, s.Err)
		return s.Calls[len(s.Calls)-1]
	}
	cases := []struct {
		name string
		data string
		lim  Limits
		want func(t *testing.T, s *Stream)
	}{
		{"the values on the stack", strings.Repeat("(", 100), Limits{Opcodes: 1000, Values: 10, Records: 10, Held: 1 << 20, Render: 10, Streams: 1}, func(t *testing.T, s *Stream) {
			assert.ErrorContains(t, s.Err, "more than 10 values")
		}},
		{"the records of a stream", calls.String() + "N.", Limits{Opcodes: 1000, Values: 100, Records: 10, Held: 1 << 20, Render: 10, Streams: 1}, func(t *testing.T, s *Stream) {
			assert.True(t, s.Truncated)
			assert.Len(t, s.Imports, 5)
		}},
		{
			"the held bytes add up over the literals", p2 + "cos\nsystem\n" + binUnicode("aaaaaa") + binUnicode("bbbbbb") + "\x86R.",
			Limits{Opcodes: 100, Values: 100, Records: 10, Held: 8, Render: 160, Streams: 1},
			func(t *testing.T, s *Stream) {
				c := lastCall(s)
				assert.Equal(t, []string{"aaaaaa"}, c.ArgStrs)
				assert.True(t, c.ArgDynamic, "the second literal is over the held bytes, so the view skips it")
				assert.Equal(t, `("aaaaaa", <string of 6 bytes>)`, c.Args)
			},
		},
		{"a list keeps maxItems items", list(maxItems + 6), DefaultLimits, func(t *testing.T, s *Stream) {
			assert.Equal(t, fmt.Sprintf("(list[%d])", maxItems), lastCall(s).Args)
		}},
		{"a list under maxItems keeps each item", list(maxItems - 1), DefaultLimits, func(t *testing.T, s *Stream) {
			assert.Equal(t, fmt.Sprintf("(list[%d])", maxItems-1), lastCall(s).Args)
		}},
		{"a long integer over maxLong is not a number", long(maxLong + 1), DefaultLimits, func(t *testing.T, s *Stream) {
			assert.Equal(t, "(<long integer>)", lastCall(s).Args)
		}},
		{"a long integer of maxLong is a number", long(2), DefaultLimits, func(t *testing.T, s *Stream) {
			assert.Equal(t, "(257)", lastCall(s).Args)
		}},
		{"a short call chain keeps its root", chain(maxRootDepth), DefaultLimits, func(t *testing.T, s *Stream) {
			assert.Equal(t, &Ref{Module: "collections", Name: "OrderedDict"}, lastCall(s).Root)
		}},
		{"a call chain past maxRootDepth has no root", chain(maxRootDepth + 3), DefaultLimits, func(t *testing.T, s *Stream) {
			assert.Nil(t, lastCall(s).Root)
		}},
		{"a GET of an unset memo slot does not hide the payload after it", p2 + "h\x05" + mal[2:], DefaultLimits, func(t *testing.T, s *Stream) {
			assert.Equal(t, []string{"os.system"}, refs(s))
			assert.Equal(t, &Ref{Module: "os", Name: "system"}, lastCall(s).Callee)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := AnalyzeBytes([]byte(tc.data), tc.lim)
			require.Len(t, a.Streams, 1)
			tc.want(t, a.Streams[0])
		})
	}
}

// TestClaimedLengthIsNotAllocated reads a 14-byte BINBYTES8 that claims 16
// GiB. A reader that allocates the claimed length runs out of memory.
func TestClaimedLengthIsNotAllocated(t *testing.T) {
	data := binary.LittleEndian.AppendUint64([]byte{0x80, 0x04, 0x8e}, 1<<34)
	data = append(data, "xxx"...)
	require.Len(t, data, 14)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	a := AnalyzeBytes(data, DefaultLimits)
	runtime.ReadMemStats(&after)
	s := a.Streams[0]
	assert.False(t, s.Complete)
	assert.ErrorContains(t, s.Err, "a literal of 17179869184 bytes runs past the 3 bytes left")
	assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(1<<20))
}

func session(limit int64) *view.Session {
	return view.NewSession(artifact.NewBudget(artifact.Limits{Bytes: limit, Reads: 1 << 10}))
}

// TestLargeLiteralIsSkipped reads a pickle with a literal of 8 MiB. The
// view skips it by its offset, so the scan reads a small part of the file.
func TestLargeLiteralIsSkipped(t *testing.T) {
	big := make([]byte, 8<<20)
	data := cat(p4, "\x8e", string(binary.LittleEndian.AppendUint64(nil, uint64(len(big)))), string(big), "0", mal[2:])
	s := session(1 << 30)
	a, err := Of(s, artifact.Memory("m.pkl", data))
	require.NoError(t, err)
	require.Len(t, a.Streams, 1)
	assert.True(t, a.Streams[0].Complete, a.Streams[0].Err)
	assert.Equal(t, []string{"os.system"}, refs(a.Streams[0]))
	assert.Less(t, s.Budget.Used(), int64(1<<20))
}

func TestBudgetErrorStopsTheStream(t *testing.T) {
	data := bytes.Repeat([]byte("N0"), 200<<10)
	a, err := Of(session(64<<10), artifact.Memory("m.pkl", data))
	require.NoError(t, err)
	var be *artifact.BudgetError
	assert.ErrorAs(t, a.Streams[0].Err, &be)
}
