package checktest

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"hash/crc32"
)

// ZipMember is one member of a zip. Deflate compresses the member, and
// the member is stored without it.
type ZipMember struct {
	Name    string
	Data    []byte
	Deflate bool
}

// Zip returns a zip of the members, as a torch zip holds them. Each local
// header holds the CRC and the sizes, with no data descriptor, as Python's
// zipfile writes them. Two members can have one name.
func Zip(members ...ZipMember) []byte {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, m := range members {
		method, body := zip.Store, m.Data
		if m.Deflate {
			method, body = zip.Deflate, deflate(m.Data)
		}
		f, err := w.CreateRaw(&zip.FileHeader{
			Name: m.Name, Method: method, CRC32: crc32.ChecksumIEEE(m.Data),
			CompressedSize64: uint64(len(body)), UncompressedSize64: uint64(len(m.Data)),
		})
		if err != nil {
			panic(err)
		}
		if _, err := f.Write(body); err != nil {
			panic(err)
		}
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func deflate(data []byte) []byte {
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.BestSpeed)
	if err != nil {
		panic(err)
	}
	if _, err := w.Write(data); err != nil {
		panic(err)
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}
