package pickle

import (
	"runtime"
	"testing"
)

// FuzzAnalyze reads random bytes as pickle streams. The view must not
// panic, and the memory of one input must stay far below what a claimed
// length could make it allocate.
func FuzzAnalyze(f *testing.F) {
	for _, s := range [][]byte{
		[]byte(mal),
		[]byte("(S'echo pwned'\nios\nsystem\n."),
		cat(p4, u("os"), "\x94", u("system"), "\x94", "h\x00h\x01\x93", u("x"), "\x85R."),
		cat(joblibArray, "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff", "N."),
		[]byte("\x80\x04\x8e\x00\x00\x00\x00\x04\x00\x00\x00xxx"),
		cat(p4, u("pickle"), u("loads"), "\x93C", string([]byte{byte(len(mal))}), mal, "\x85R."),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		AnalyzeBytes(data, DefaultLimits)
		runtime.ReadMemStats(&after)
		if used := after.TotalAlloc - before.TotalAlloc; used > 64<<20+uint64(64*len(data)) {
			t.Fatalf("the view allocated %d bytes for an input of %d bytes", used, len(data))
		}
	})
}
