package pickle

import (
	"bytes"
	"runtime"
	"testing"
)

// FuzzAnalyze reads random bytes as pickle streams, and as the framed
// members of a legacy torch tar. The view must not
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
		cat("\x80\x02K\x01.\x80\x02X\x01\x00\x00\x000X\x03\x00\x00\x00cpuctorch\nFloatStorage\n\x87.", "\x01\x00\x00\x00\x00\x00\x00\x00abcd", "\x80\x02].", mal),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		AnalyzeBytes(data, DefaultLimits)
		for _, f := range []*framing{&storageFraming, &tensorFraming} {
			analyzeFramed(bytes.NewReader(data), int64(len(data)), DefaultLimits, f)
		}
		runtime.ReadMemStats(&after)
		if used := after.TotalAlloc - before.TotalAlloc; used > 64<<20+uint64(64*len(data)) {
			t.Fatalf("the view allocated %d bytes for an input of %d bytes", used, len(data))
		}
	})
}
