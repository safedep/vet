package checktest

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// Npy returns a NumPy array file of version 1.0 with one item of the
// dtype descr, as numpy.save writes its header, and the payload as its
// data. An array of the object dtype "|O" holds a pickle stream.
func Npy(descr string, payload []byte) []byte {
	return NpyOf("'"+descr+"'", payload)
}

// NpyOf returns a NumPy array file as Npy does, with descr as the Python
// literal of the dtype, such as "[('a', '<f8'), ('b', '|O')]" for a
// structured dtype.
func NpyOf(descr string, payload []byte) []byte {
	hdr := fmt.Sprintf("{'descr': %s, 'fortran_order': False, 'shape': (1,), }", descr)
	hdr += strings.Repeat(" ", 64-(10+len(hdr)+1)%64) + "\n"
	out := append([]byte("\x93NUMPY\x01\x00"), binary.LittleEndian.AppendUint16(nil, uint16(len(hdr)))...)
	return append(append(out, hdr...), payload...)
}
