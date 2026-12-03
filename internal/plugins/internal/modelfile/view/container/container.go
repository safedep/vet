// Package container is the view of the files that hold pickle streams: a
// torch zip, the legacy tar format of torch.save, a NumPy array or
// archive, and the zlib, gzip and bzip2 wrappers of joblib. It reads a
// zip from its central directory by range reads, compares the central
// directory with the local headers, and finds each member that holds a
// pickle. It finds a 7z, an xz or an lzma wrapper by its magic and does
// not unpack it. A format that it finds and does not read is a problem.
package container

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
)

// Opaque lists the wrappers that vet finds by their magic and does not
// unpack.
var Opaque = []artifact.Format{artifact.Format7z, artifact.FormatXZ, artifact.FormatLZMA}

// sniffLen is the count of bytes that the view reads at the start of a
// part and of a member.
const sniffLen = 4 << 10

// maxDecoded is the most bytes that the view decodes from one wrapper or
// one deflated member. artifact.MaxDecoded caps the sum for the artifact.
const maxDecoded = 128 << 20

// torchRaw are the members of a torch zip that torch.load reads as raw
// bytes and never unpickles.
var torchRaw = regexp.MustCompile(`(^|/)(data/\d+|version|byteorder|\.format_version|\.storage_alignment|\.data/serialization_id|\.data/version)$`)

var v = view.New("container", Applies, parse)

// Applies reports whether the view reads the part: a file that can hold a
// pickle stream.
func Applies(p *artifact.Part) bool {
	return slices.Contains([]artifact.Format{
		artifact.FormatPickle, artifact.FormatZip, artifact.FormatNumpy, artifact.FormatGzip,
		artifact.FormatBzip2, artifact.FormatXZ, artifact.Format7z,
	}, p.Format)
}

// Of returns the container view of a part.
func Of(s *view.Session, p *artifact.Part) (*Archive, error) { return v.Of(s, p) }

// Archive is what the view finds in a part.
type Archive struct {
	// Format is what the first bytes of the part show, or "" when they
	// show no format that the view knows.
	Format artifact.Format
	// Zip is the central directory, at the start of the part or found
	// from the end record.
	Zip       *Zip
	Members   []Member
	Anomalies []Anomaly
	// Problems are the members and the wrappers that vet could not read.
	// A part with a problem is partly checked.
	Problems []error
}

// Member is a pickle stream in the part.
type Member struct {
	// Name is the place of the stream in the part: a zip member, the
	// object array of a NumPy file, or the name of a wrapper.
	Name string
	// Offset and Size are the byte range of the stream in the part, when
	// Data is nil. Data holds the decoded stream of a compressed member.
	Offset int64
	Size   int64
	Data   []byte
	// Dialect is the record framing of a member of a legacy torch tar, or
	// "" for one pickle stream.
	Dialect artifact.Dialect
}

// Sniff returns the format that the first bytes of a part or a member
// show, or "".
func Sniff(h []byte) artifact.Format {
	if f := artifact.ByContent(h); f != "" && f != artifact.FormatSafetensors {
		return f
	}
	switch {
	case bytes.HasPrefix(h, []byte{0x5d, 0x00, 0x00}):
		return artifact.FormatLZMA
	case len(h) >= 2 && h[0] == 0x78 && (uint16(h[0])<<8|uint16(h[1]))%31 == 0:
		return artifact.FormatZlib
	case len(h) > 262 && string(h[257:262]) == "ustar":
		return artifact.FormatTar
	case len(h) > 0 && strings.IndexByte("(c]}", h[0]) >= 0:
		return artifact.FormatPickle
	}
	return ""
}

func parse(b *artifact.Blob) (*Archive, error) {
	head, err := readAt(b, 0, int(min(b.Size(), sniffLen)))
	if err != nil {
		return nil, err
	}
	a := &Archive{Format: Sniff(head)}
	switch a.Format {
	case artifact.FormatZip:
		z, err := openZip(b, b.Size())
		if err != nil {
			a.Problems = append(a.Problems, err)
			return a, budgetErr(err)
		}
		return a, a.scanZip(b, z)
	case artifact.FormatNumpy:
		m, err := npyMember("npy-object", head, 0, b.Size())
		if err != nil {
			a.Problems = append(a.Problems, err)
		} else if m != nil {
			a.Members = append(a.Members, *m)
		}
	case artifact.FormatGzip, artifact.FormatZlib, artifact.FormatBzip2:
		data, err := decode(b, a.Format, bufio.NewReaderSize(io.NewSectionReader(b, 0, b.Size()), 64<<10))
		if err != nil {
			a.Problems = append(a.Problems, fmt.Errorf("the %s wrapper: %w", a.Format, err))
		}
		if be := budgetErr(err); be != nil {
			return a, be
		}
		a.Members = append(a.Members, Member{Name: string(a.Format), Data: data})
	case artifact.FormatTar:
		return a, a.scanTar(b)
	case artifact.Format7z, artifact.FormatXZ, artifact.FormatLZMA:
		a.Problems = append(a.Problems, fmt.Errorf("vet does not unpack the %s wrapper, so it did not check what the wrapper holds", a.Format))
	case "":
		// Python's zipfile finds a zip from its end record, so bytes before
		// the archive do not stop it from loading.
		if z, err := openZip(b, b.Size()); err == nil && len(z.Entries) > 0 {
			return a, a.scanZip(b, z)
		}
	case artifact.FormatPickle:
	default:
		// A format that the view sniffs and does not read must not pass as
		// a clean pickle.
		a.Problems = append(a.Problems, fmt.Errorf("vet does not read the %s container, so it did not check what the container holds", a.Format))
	}
	return a, nil
}

// Container reports whether the part is a container or a wrapper, and not
// a bare pickle stream. The split gives the pickle streams of a container
// as parts of their own, so a check of a pickle stream skips the
// container.
func (a *Archive) Container() bool {
	return a.Format != artifact.FormatPickle && (a.Format != "" || a.Zip != nil)
}

// budgetErr returns err when it is a budget error. A view that ran out of
// budget fails, so the scan is partly checked.
func budgetErr(err error) error {
	var be *artifact.BudgetError
	if errors.As(err, &be) {
		return err
	}
	return nil
}

func (a *Archive) scanZip(b *artifact.Blob, z *Zip) error {
	a.Zip = z
	crcs := map[*Entry]uint32{}
	for _, e := range z.Entries {
		if torchRaw.MatchString(e.Name) {
			continue
		}
		if err := a.scanMember(b, e, crcs); err != nil {
			if be := budgetErr(err); be != nil {
				return be
			}
			a.Problems = append(a.Problems, err)
		}
	}
	a.Anomalies = z.anomalies(crcs)
	if a.Format != artifact.FormatZip || z.Prefix > 0 {
		first := int64(-1)
		for _, e := range z.Entries {
			if first < 0 || int64(e.HeaderOffset) < first {
				first = int64(e.HeaderOffset)
			}
		}
		a.Anomalies = append(a.Anomalies, Anomaly{Kind: "prepended-data", Info: fmt.Sprintf("%d bytes before the first local header", first)})
	}
	return nil
}

// scanMember sniffs the first bytes of a member, and reads the rest only
// when the member holds a pickle or an object array. An npz of float
// arrays then costs one small read for each member.
func (a *Archive) scanMember(b *artifact.Blob, e *Entry, crcs map[*Entry]uint32) error {
	if err := readLocal(b, b.Size(), e); err != nil {
		return err
	}
	if e.Method != 0 && e.Method != 8 {
		return fmt.Errorf("the member %q uses the compression method %d, which vet does not read", e.Name, e.Method)
	}
	raw := io.NewSectionReader(b, int64(e.DataOffset), int64(e.CompSize))
	head, err := sniffMember(raw, e.Method)
	if err != nil {
		return fmt.Errorf("the member %q: %w", e.Name, err)
	}
	switch f := Sniff(head); {
	case f == artifact.FormatNumpy:
		m, err := npyMember(e.Name, head, 0, int64(e.Size))
		if err != nil || m == nil {
			return err
		}
	case pickleCandidate(e.Name, head, f):
	default:
		return nil
	}
	if e.Method == 0 {
		crc, err := crcOf(raw)
		if err != nil {
			return fmt.Errorf("the member %q: %w", e.Name, err)
		}
		crcs[e] = crc
		return a.addMember(e.Name, head, int64(e.DataOffset), int64(e.CompSize), nil)
	}
	data, err := decode(b, artifact.Format("deflate"), bufio.NewReaderSize(raw, 64<<10))
	if be := budgetErr(err); be != nil {
		return be
	}
	crcs[e] = crc32.ChecksumIEEE(data)
	if err != nil {
		a.Problems = append(a.Problems, fmt.Errorf("the member %q: %w", e.Name, err))
	}
	return a.addMember(e.Name, head, 0, int64(len(data)), data)
}

// addMember adds the pickle stream of a member: the member, or the
// payload of an object array.
func (a *Archive) addMember(name string, head []byte, off, size int64, data []byte) error {
	if Sniff(head) != artifact.FormatNumpy {
		a.Members = append(a.Members, Member{Name: name, Offset: off, Size: size, Data: data})
		return nil
	}
	m, err := npyMember(name, head, off, size)
	if err != nil || m == nil {
		return err
	}
	if data != nil {
		m.Data, m.Offset = data[m.Offset:], 0
	}
	a.Members = append(a.Members, *m)
	return nil
}

// pickleName reports whether a member name claims a pickle.
func pickleName(name string) bool {
	return slices.Contains([]string{".pkl", ".p", ".pickle"}, path.Ext(name))
}

// pickleCandidate reports whether a member is a pickle stream to read. A
// member with a protocol 2 or later head is one whatever its name. A
// member whose name claims a pickle is one whatever its first opcode,
// because Sniff knows only some first opcodes and the loader reads the
// member by its name. A member with no name claim that starts with a
// protocol 0 or 1 opcode is not one, because those opcodes are also
// common first letters of text.
func pickleCandidate(name string, head []byte, f artifact.Format) bool {
	return f == artifact.FormatPickle && head[0] == 0x80 || len(head) > 0 && pickleName(name)
}

func sniffMember(raw *io.SectionReader, method uint16) ([]byte, error) {
	head, err := readAt(raw, 0, int(min(raw.Size(), sniffLen)))
	if err != nil || method == 0 {
		return head, err
	}
	out, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(head)), sniffLen))
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("the deflate data is bad: %w", err)
	}
	return out, nil
}

func crcOf(r io.Reader) (uint32, error) {
	h := crc32.NewIEEE()
	_, err := io.Copy(h, bufio.NewReaderSize(r, 64<<10))
	return h.Sum32(), err
}

// decode reads a compressed stream to at most maxDecoded bytes, and
// charges them to the decoded bytes of the budget of b. It returns the
// bytes that it decoded before an error, so a check still sees the start
// of a stream that breaks. It stops a stream at the room that the budget
// has left, and then gives a *artifact.BudgetError and no bytes, so the
// view never holds more than artifact.MaxDecoded for the artifact.
func decode(b *artifact.Blob, f artifact.Format, r io.Reader) ([]byte, error) {
	var rd io.Reader
	var err error
	switch f {
	case artifact.FormatGzip:
		rd, err = gzip.NewReader(r)
	case artifact.FormatZlib:
		rd, err = zlib.NewReader(r)
	case artifact.FormatBzip2:
		rd = bzip2.NewReader(r)
	default:
		rd = flate.NewReader(r)
	}
	if err != nil {
		return nil, err
	}
	room := b.DecodedRoom()
	limit := min(maxDecoded, room)
	data, err := io.ReadAll(io.LimitReader(rd, limit+1))
	if int64(len(data)) > limit {
		if limit < maxDecoded {
			// The data is over the room, so the charge fails.
			return nil, b.Decoded(int64(len(data)))
		}
		data, err = data[:maxDecoded], fmt.Errorf("the decoded data is over the limit of %d bytes", maxDecoded)
	}
	if cerr := b.Decoded(int64(len(data))); cerr != nil {
		return nil, cerr
	}
	return data, err
}

var npyDescr = regexp.MustCompile(`'descr':\s*('[^']*'|\[)`)

// npyObject is a type string of the object dtype in a descr: the code O
// with an optional subarray shape, byte-order prefix and width, such as
// '|O', '<O', 'O8' or '(2,)|O', or the name object. NumPy writes '|O', and
// a hand-built file can write any form that numpy.dtype reads.
var npyObject = regexp.MustCompile(`['"](\([\d,\s]*\))?[|<>=]?(O\d*|object_?)['"]`)

// npyMember returns the pickle stream of a NumPy array of the object
// dtype, or nil for another dtype. A structured dtype can hold an object
// field too. A descr that the view cannot read can hold one, so the view
// reads its payload. head starts at the array, which is at off in the
// part.
func npyMember(name string, head []byte, off, size int64) (*Member, error) {
	if len(head) < 12 {
		return nil, fmt.Errorf("the NumPy array %q has a short header", name)
	}
	hl, start := int(head[8])|int(head[9])<<8, 10
	if head[6] != 1 {
		hl, start = int(head[8])|int(head[9])<<8|int(head[10])<<16|int(head[11])<<24, 12
	}
	if hl < 0 || start+hl > len(head) {
		return nil, fmt.Errorf("the NumPy array %q has a header over %d bytes", name, len(head))
	}
	hdr := string(head[start : start+hl])
	switch d := npyDescr.FindStringSubmatch(hdr); {
	case d == nil:
	case d[1] == "[":
		if !npyObject.MatchString(hdr) {
			return nil, nil
		}
	case !strings.Contains(d[1], "O") && !npyObject.MatchString(d[1]):
		return nil, nil
	}
	body := int64(start + hl)
	if body >= size {
		return nil, fmt.Errorf("the NumPy array %q has no data after its header", name)
	}
	return &Member{Name: name, Offset: off + body, Size: size - body}, nil
}

// Parts returns a part of p for each member: a byte range of p for a
// stored stream, or the decoded bytes of a compressed one. A decoded
// wrapper can hold another container, so its format comes from its
// content.
func (a *Archive) Parts(p *artifact.Part) []*artifact.Part {
	out := make([]*artifact.Part, 0, len(a.Members))
	for _, m := range a.Members {
		name := m.Name
		if p.Origin.Element != "" {
			name = p.Origin.Element + "/" + name
		}
		c := artifact.Class{Kind: artifact.Weights, Format: artifact.FormatPickle, Dialect: m.Dialect}
		if m.Data == nil {
			out = append(out, p.Range(c, name, m.Offset, m.Size))
			continue
		}
		if f := Sniff(m.Data[:min(len(m.Data), sniffLen)]); f != "" {
			c.Format = f
		}
		out = append(out, p.Decoded(c, name, m.Data))
	}
	return out
}
