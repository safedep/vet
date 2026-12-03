package container

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Entry is one record of the central directory, with what its local
// header says.
type Entry struct {
	Name        string
	LocalName   string
	Flags       uint16
	LocalFlags  uint16
	Method      uint16
	LocalMethod uint16
	CRC32       uint32
	CompSize    uint64
	Size        uint64
	// HeaderOffset is the offset of the local header in the part, with
	// the prepended bytes.
	HeaderOffset uint64
	DataOffset   uint64
	localRead    bool
}

// Zip is the central directory of a zip, read by range reads from its end.
type Zip struct {
	Entries []*Entry
	// Prefix is the count of bytes before the archive that its offsets
	// leave out: data prepended to the archive.
	Prefix int64
}

const (
	sigEOCD    = 0x06054b50
	sigEOCD64L = 0x07064b50
	sigEOCD64  = 0x06064b50
	sigCentral = 0x02014b50
	sigLocal   = 0x04034b50
)

// maxDirectory is the largest central directory that the view reads. A
// torch zip with a thousand tensors has a directory of about 100 KiB.
const maxDirectory = 16 << 20

func readAt(r io.ReaderAt, off int64, n int) ([]byte, error) {
	b := make([]byte, n)
	k, err := r.ReadAt(b, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return b[:k], nil
}

// openZip reads the end record and the central directory of r, as Python's
// zipfile and the miniz reader of torch find them.
func openZip(r io.ReaderAt, size int64) (*Zip, error) {
	tail := min(int64(65535+22+20), size)
	buf, err := readAt(r, size-tail, int(tail))
	if err != nil {
		return nil, err
	}
	p := -1
	for i := len(buf) - 22; i >= 0; i-- {
		if binary.LittleEndian.Uint32(buf[i:]) == sigEOCD {
			p = i
			break
		}
	}
	if p < 0 {
		return nil, errors.New("the zip has no end of central directory record")
	}
	eocdOff := size - tail + int64(p)
	e := buf[p:]
	count := uint64(binary.LittleEndian.Uint16(e[10:]))
	cdSize := uint64(binary.LittleEndian.Uint32(e[12:]))
	cdOff := uint64(binary.LittleEndian.Uint32(e[16:]))
	if p >= 20 && binary.LittleEndian.Uint32(buf[p-20:]) == sigEOCD64L {
		recOff := eocdOff - 20 - 56
		rec, err := zip64Record(r, recOff, int64(binary.LittleEndian.Uint64(buf[p-20+8:])))
		if err != nil {
			return nil, err
		}
		if count == 0xffff || cdSize == 0xffffffff || cdOff == 0xffffffff {
			count = binary.LittleEndian.Uint64(rec.data[32:])
			cdSize = binary.LittleEndian.Uint64(rec.data[40:])
			cdOff = binary.LittleEndian.Uint64(rec.data[48:])
		}
		eocdOff = rec.off
	}
	if cdSize > maxDirectory || cdSize > uint64(size) || cdOff > uint64(size) {
		return nil, fmt.Errorf("the zip claims a central directory of %d bytes at %d, which the file cannot hold", cdSize, cdOff)
	}
	z := &Zip{}
	// A writer that prepends data leaves the offsets relative to the start
	// of the zip, as Python's zipfile assumes.
	if end := int64(cdOff + cdSize); end < eocdOff {
		z.Prefix = eocdOff - end
	}
	cd, err := readAt(r, int64(cdOff)+z.Prefix, int(cdSize))
	if err != nil {
		return nil, err
	}
	for i, q := uint64(0), 0; i < count; i++ {
		if q+46 > len(cd) || binary.LittleEndian.Uint32(cd[q:]) != sigCentral {
			return nil, fmt.Errorf("the zip has a bad central record %d", i)
		}
		c := cd[q:]
		ent := &Entry{
			Flags:        binary.LittleEndian.Uint16(c[8:]),
			Method:       binary.LittleEndian.Uint16(c[10:]),
			CRC32:        binary.LittleEndian.Uint32(c[16:]),
			CompSize:     uint64(binary.LittleEndian.Uint32(c[20:])),
			Size:         uint64(binary.LittleEndian.Uint32(c[24:])),
			HeaderOffset: uint64(binary.LittleEndian.Uint32(c[42:])),
		}
		nl := int(binary.LittleEndian.Uint16(c[28:]))
		xl := int(binary.LittleEndian.Uint16(c[30:]))
		cl := int(binary.LittleEndian.Uint16(c[32:]))
		if q+46+nl+xl+cl > len(cd) {
			return nil, fmt.Errorf("the zip has a short central record %d", i)
		}
		ent.Name = string(c[46 : 46+nl])
		zip64Extra(ent, c[46+nl:46+nl+xl])
		ent.HeaderOffset += uint64(z.Prefix)
		z.Entries = append(z.Entries, ent)
		q += 46 + nl + xl + cl
	}
	return z, nil
}

type record struct {
	off  int64
	data []byte
}

// zip64Record reads the zip64 end record. It sits 56 bytes before the
// locator, and the locator offset leaves out the prepended bytes.
func zip64Record(r io.ReaderAt, near, claimed int64) (record, error) {
	for _, off := range []int64{near, claimed} {
		if off < 0 {
			continue
		}
		rec, err := readAt(r, off, 56)
		if err != nil {
			return record{}, err
		}
		if len(rec) == 56 && binary.LittleEndian.Uint32(rec) == sigEOCD64 {
			return record{off, rec}, nil
		}
	}
	return record{}, errors.New("the zip has a bad zip64 end record")
}

func zip64Extra(e *Entry, x []byte) {
	for len(x) >= 4 {
		id := binary.LittleEndian.Uint16(x)
		l := int(binary.LittleEndian.Uint16(x[2:]))
		if 4+l > len(x) {
			return
		}
		if id == 1 {
			d := x[4 : 4+l]
			if e.Size == 0xffffffff && len(d) >= 8 {
				e.Size, d = binary.LittleEndian.Uint64(d), d[8:]
			}
			if e.CompSize == 0xffffffff && len(d) >= 8 {
				e.CompSize, d = binary.LittleEndian.Uint64(d), d[8:]
			}
			if e.HeaderOffset == 0xffffffff && len(d) >= 8 {
				e.HeaderOffset = binary.LittleEndian.Uint64(d)
			}
		}
		x = x[4+l:]
	}
}

// localName is the length of a member name that the first read of a
// local header covers.
const localName = 512

// readLocal reads the local header of e and sets the data offset as miniz
// does: from the name and extra lengths of the local header.
func readLocal(r io.ReaderAt, size int64, e *Entry) error {
	if e.HeaderOffset > uint64(size) {
		return fmt.Errorf("the member %q starts past the end of the file", e.Name)
	}
	h, err := readAt(r, int64(e.HeaderOffset), 30+localName)
	if err != nil {
		return err
	}
	if len(h) < 30 || binary.LittleEndian.Uint32(h) != sigLocal {
		return fmt.Errorf("the member %q has a bad local header", e.Name)
	}
	e.LocalFlags = binary.LittleEndian.Uint16(h[6:])
	e.LocalMethod = binary.LittleEndian.Uint16(h[8:])
	nl := int(binary.LittleEndian.Uint16(h[26:]))
	xl := int(binary.LittleEndian.Uint16(h[28:]))
	if 30+nl > len(h) {
		if h, err = readAt(r, int64(e.HeaderOffset), 30+nl); err != nil {
			return err
		}
	}
	if 30+nl > len(h) {
		return fmt.Errorf("the member %q has a short local header", e.Name)
	}
	e.LocalName = string(h[30 : 30+nl])
	e.DataOffset = e.HeaderOffset + 30 + uint64(nl) + uint64(xl)
	if e.DataOffset > uint64(size) || e.CompSize > uint64(size)-e.DataOffset {
		return fmt.Errorf("the member %q runs past the end of the file", e.Name)
	}
	e.localRead = true
	return nil
}

// Anomaly is a place where the central directory and a local header
// disagree, or where the archive has a shape that makes two zip readers
// see different files.
type Anomaly struct {
	Entry string
	// Kind is one of duplicate-name, local-name-mismatch, encrypted-flag,
	// flag-mismatch, method-mismatch, crc-mismatch and prepended-data.
	Kind string
	Info string
}

// anomalies compares the central and the local view of each entry whose
// local header the view read. crcs holds the CRC of each member that the
// view read whole.
func (z *Zip) anomalies(crcs map[*Entry]uint32) []Anomaly {
	var out []Anomaly
	seen := map[string]int{}
	for _, e := range z.Entries {
		seen[e.Name]++
		if seen[e.Name] == 2 {
			out = append(out, Anomaly{Entry: e.Name, Kind: "duplicate-name"})
		}
		if !e.localRead {
			continue
		}
		if e.LocalName != e.Name {
			out = append(out, Anomaly{Entry: e.Name, Kind: "local-name-mismatch", Info: "the local header names " + e.LocalName})
		}
		if e.Flags&1 != 0 || e.LocalFlags&1 != 0 {
			out = append(out, Anomaly{Entry: e.Name, Kind: "encrypted-flag"})
		}
		if e.Flags != e.LocalFlags {
			out = append(out, Anomaly{Entry: e.Name, Kind: "flag-mismatch", Info: fmt.Sprintf("central flags %#x, local flags %#x", e.Flags, e.LocalFlags)})
		}
		if e.Method != e.LocalMethod {
			out = append(out, Anomaly{Entry: e.Name, Kind: "method-mismatch", Info: fmt.Sprintf("central method %d, local method %d", e.Method, e.LocalMethod)})
		}
		if crc, ok := crcs[e]; ok && crc != e.CRC32 {
			out = append(out, Anomaly{Entry: e.Name, Kind: "crc-mismatch", Info: fmt.Sprintf("the central directory gives %08x, the data has %08x", e.CRC32, crc)})
		}
	}
	return out
}
