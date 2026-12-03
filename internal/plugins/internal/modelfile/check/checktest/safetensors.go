package checktest

import "encoding/binary"

// Safetensors returns a safetensors file: the 8-byte length of the JSON
// header, the header, and the data.
func Safetensors(header string, data []byte) []byte {
	out := binary.LittleEndian.AppendUint64(nil, uint64(len(header)))
	return append(append(out, header...), data...)
}
