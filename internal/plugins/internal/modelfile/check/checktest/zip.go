package checktest

import (
	"archive/zip"
	"bytes"
	"hash/crc32"
)

// ZipMember is one stored member of a zip.
type ZipMember struct {
	Name string
	Data []byte
}

// Zip returns a zip of stored members, as a torch zip holds them. Each
// local header holds the CRC and the sizes, with no data descriptor, as
// Python's zipfile writes them. Two members can have one name.
func Zip(members ...ZipMember) []byte {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, m := range members {
		f, err := w.CreateRaw(&zip.FileHeader{
			Name: m.Name, Method: zip.Store, CRC32: crc32.ChecksumIEEE(m.Data),
			CompressedSize64: uint64(len(m.Data)), UncompressedSize64: uint64(len(m.Data)),
		})
		if err != nil {
			panic(err)
		}
		if _, err := f.Write(m.Data); err != nil {
			panic(err)
		}
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}
