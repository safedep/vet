package checktest

import (
	"encoding/binary"
	"strings"
)

// LegacyCount returns the pickle of a count, which starts the storages and
// the tensors members of a legacy torch tar.
func LegacyCount(n int32) []byte {
	return append(binary.LittleEndian.AppendUint32([]byte("\x80\x02J"), uint32(n)), '.')
}

// LegacyStorage returns one record of the storages member of a legacy
// torch tar: the pickle of (key, "cpu", storage type), the count of
// elements as an int64, little-endian, and the data.
func LegacyStorage(key, storageType string, elems int64, data []byte) []byte {
	b := append(legacyRecord(key, "cpu", storageType), binary.LittleEndian.AppendUint64(nil, uint64(elems))...)
	return append(b, data...)
}

// LegacyTensor returns one record of the tensors member of a legacy torch
// tar: the pickle of (key, storage key, tensor type), then ndim as an
// int32, four bytes that torch skips, the sizes and the strides as int64,
// and the storage offset.
func LegacyTensor(key, storageKey, tensorType string, sizes ...int64) []byte {
	b := binary.LittleEndian.AppendUint32(legacyRecord(key, storageKey, tensorType), uint32(len(sizes)))
	b = append(b, 0, 0, 0, 0)
	for range 2 {
		for _, s := range sizes {
			b = binary.LittleEndian.AppendUint64(b, uint64(s))
		}
	}
	return binary.LittleEndian.AppendUint64(b, 0)
}

// LegacyViews returns the pickle of an empty list of storage views, which
// ends the storages member of a legacy torch tar.
func LegacyViews() []byte { return []byte("\x80\x02]q\x00.") }

// legacyRecord returns the pickle of the tuple (a, b, global g).
func legacyRecord(a, b, g string) []byte {
	out := []byte("\x80\x02")
	for _, s := range []string{a, b} {
		out = binary.LittleEndian.AppendUint32(append(out, 'X'), uint32(len(s)))
		out = append(out, s...)
	}
	i := strings.LastIndexByte(g, '.')
	return append(out, "c"+g[:i]+"\n"+g[i+1:]+"\n\x87."...)
}
