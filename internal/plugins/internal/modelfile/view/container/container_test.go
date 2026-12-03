package container

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
)

const mal = "\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R."

type member struct {
	name   string
	data   string
	method uint16
}

func zipOf(t testing.TB, members ...member) []byte {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, m := range members {
		f, err := w.CreateHeader(&zip.FileHeader{Name: m.name, Method: m.method})
		require.NoError(t, err)
		_, err = f.Write([]byte(m.data))
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	return buf.Bytes()
}

func npy(descr, payload string) string {
	hdr := fmt.Sprintf("{'descr': '%s', 'fortran_order': False, 'shape': (1,), }", descr)
	hdr += string(bytes.Repeat([]byte(" "), 64-(10+len(hdr)+1)%64)) + "\n"
	return "\x93NUMPY\x01\x00" + string(binary.LittleEndian.AppendUint16(nil, uint16(len(hdr)))) + hdr + payload
}

func session() *view.Session {
	return view.NewSession(artifact.NewBudget(artifact.Limits{Bytes: 64 << 20, Reads: 1 << 10}))
}

func parts(t *testing.T, path string, data []byte) (*Archive, []string) {
	p := artifact.Memory(path, data)
	a, err := Of(session(), p)
	require.NoError(t, err)
	var out []string
	for _, k := range a.Parts(p) {
		b, err := k.Open(artifact.NewBudget(artifact.Limits{Bytes: 1 << 20, Reads: 10}))
		require.NoError(t, err)
		got, err := b.Bytes(1 << 20)
		require.NoError(t, err)
		out = append(out, fmt.Sprintf("%s %s %s", k.Ref(), k.Format, got))
	}
	return a, out
}

func kinds(a *Archive) []string {
	var out []string
	for _, x := range a.Anomalies {
		out = append(out, x.Kind)
	}
	return out
}

// patch replaces the first old after the start of each signature.
func patch(data []byte, sig string, at int, fn func([]byte)) []byte {
	out := bytes.Clone(data)
	for p := 0; ; p += 4 {
		i := bytes.Index(out[p:], []byte(sig))
		if i < 0 {
			return out
		}
		p += i
		fn(out[p+at:])
	}
}

var torch = []member{{"archive/data.pkl", mal, zip.Store}, {"archive/version", "3\n", zip.Store}, {"archive/data/0", "cccc", zip.Store}}

func TestZipMembers(t *testing.T) {
	cases := []struct {
		name    string
		data    []byte
		parts   []string
		anomaly []string
	}{
		{"torch zip", zipOf(t, torch...), []string{`m.pt#archive/data.pkl pickle ` + mal}, nil},
		{
			"hidden member with a protocol 2 head", zipOf(t, member{"archive/config.p", mal, zip.Store}, member{"archive/x.bin", mal, zip.Store}),
			[]string{`m.pt#archive/config.p pickle ` + mal, `m.pt#archive/x.bin pickle ` + mal},
			nil,
		},
		{
			"text that starts with a protocol 0 opcode", zipOf(t, member{"archive/code/m.py", "class M:\n", zip.Store}, member{"archive/a.pkl", "(lp0\n.", zip.Store}),
			[]string{"m.pt#archive/a.pkl pickle (lp0\n."},
			nil,
		},
		{"deflated member", zipOf(t, member{"archive/data.pkl", mal, zip.Deflate}), []string{`m.pt#archive/data.pkl pickle ` + mal}, nil},
		{
			"npz", zipOf(t, member{"a.npy", npy("<f8", "\x00\x00\x00\x00\x00\x00\x00\x00"), zip.Deflate}, member{"b.npy", npy("|O", mal), zip.Deflate}, member{"c.npy", npy("|O", mal), zip.Store}),
			[]string{`m.pt#b.npy pickle ` + mal, `m.pt#c.npy pickle ` + mal},
			nil,
		},
		{"local name differs", patch(zipOf(t, torch...), "PK\x03\x04", 30, func(b []byte) { copy(b, "archive/data.txt") }), nil, []string{"local-name-mismatch"}},
		{"encryption flag", patch(zipOf(t, torch[0]), "PK\x03\x04", 6, func(b []byte) { b[0] |= 1 }), nil, []string{"encrypted-flag", "flag-mismatch"}},
		{"method differs", patch(zipOf(t, torch[0]), "PK\x03\x04", 8, func(b []byte) { b[0] = 8 }), nil, []string{"method-mismatch"}},
		{"central CRC zeroed", patch(zipOf(t, torch[0]), "PK\x01\x02", 16, func(b []byte) { copy(b, "\x00\x00\x00\x00") }), nil, []string{"crc-mismatch"}},
		{"duplicate names", zipOf(t, torch[0], torch[0]), nil, []string{"duplicate-name"}},
		{"prepended bytes", append(make([]byte, 100), zipOf(t, torch[0])...), nil, []string{"prepended-data"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, got := parts(t, "m.pt", tc.data)
			assert.Empty(t, a.Problems)
			if tc.parts != nil {
				assert.Equal(t, tc.parts, got)
			}
			assert.Equal(t, tc.anomaly, kinds(a))
		})
	}
}

func TestStoredMemberIsAByteRangeOfTheFile(t *testing.T) {
	data := zipOf(t, torch...)
	p := artifact.Memory("m.pt", data)
	a, err := Of(session(), p)
	require.NoError(t, err)
	kids := a.Parts(p)
	require.Len(t, kids, 1)
	assert.Equal(t, int64(bytes.Index(data, []byte(mal))), kids[0].Origin.Offset)
}

// TestNpzReadsASniffOfEachMember reads an npz with float arrays of 1 MiB.
// The view reads a 4 KiB sniff of each member, not the arrays.
func TestNpzReadsASniffOfEachMember(t *testing.T) {
	var ms []member
	for i := range 8 {
		ms = append(ms, member{fmt.Sprintf("a%d.npy", i), npy("<f8", string(make([]byte, 1<<20))), zip.Store})
	}
	s := session()
	a, err := Of(s, artifact.Memory("a.npz", zipOf(t, ms...)))
	require.NoError(t, err)
	assert.Empty(t, a.Members)
	assert.Less(t, s.Budget.Used(), int64(200<<10))
}

func compress(t *testing.T, w func(io.Writer) io.WriteCloser) []byte {
	var buf bytes.Buffer
	c := w(&buf)
	_, err := c.Write([]byte(mal))
	require.NoError(t, err)
	require.NoError(t, c.Close())
	return buf.Bytes()
}

// bz2 is mal compressed with bzip2. The standard library has no bzip2
// writer.
const bz2 = "\x42\x5a\x68\x39\x31\x41\x59\x26\x53\x59\x45\x1f\xec\xea\x00\x00\x0a\xd3\xc0\x50\x10\x00\x01\x10\x40\x0e\x22\x8c\x20\x42\x00\x20\x00\x22\x26\x80\xf5\x1a\x7a\x9e\x90\xa1\xa6\x98\x00\x77\x6c\x28\x22\x40\x2b\x9e\x2a\x44\x32\x9f\x8b\xb9\x22\x9c\x28\x48\x22\x8f\xf6\x75\x00"

func TestWrappers(t *testing.T) {
	gz := compress(t, func(w io.Writer) io.WriteCloser { return gzip.NewWriter(w) })
	zl := compress(t, func(w io.Writer) io.WriteCloser { return zlib.NewWriter(w) })
	cases := []struct {
		name    string
		data    []byte
		format  artifact.Format
		parts   []string
		problem string
	}{
		{"zlib", zl, artifact.FormatZlib, []string{`m.joblib#zlib pickle ` + mal}, ""},
		{"gzip", gz, artifact.FormatGzip, []string{`m.joblib#gzip pickle ` + mal}, ""},
		{"bzip2", []byte(bz2), artifact.FormatBzip2, []string{`m.joblib#bzip2 pickle ` + mal}, ""},
		{"broken gzip keeps the start", gz[:len(gz)-12], artifact.FormatGzip, []string{`m.joblib#gzip pickle ` + mal[:len(mal)-2]}, "the gzip wrapper"},
		{"npy object array", []byte(npy("|O", mal)), artifact.FormatNumpy, []string{`m.joblib#npy-object pickle ` + mal}, ""},
		{"npy float array", []byte(npy("<f8", "\x00\x00\x00\x00\x00\x00\x00\x00")), artifact.FormatNumpy, nil, ""},
		{"xz", []byte("\xfd7zXZ\x00\x00\x04"), artifact.FormatXZ, nil, "vet does not unpack the xz wrapper"},
		{"lzma", []byte("\x5d\x00\x00\x80\x00\xff\xff"), artifact.FormatLZMA, nil, "vet does not unpack the lzma wrapper"},
		{"7z", []byte("7z\xbc\xaf\x27\x1c\x00\x04"), artifact.Format7z, nil, "vet does not unpack the 7z wrapper"},
		{"raw pickle", []byte(mal), artifact.FormatPickle, nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, got := parts(t, "m.joblib", tc.data)
			assert.Equal(t, tc.format, a.Format)
			assert.Equal(t, tc.parts, got)
			if tc.problem == "" {
				assert.Empty(t, a.Problems)
			} else {
				assert.ErrorContains(t, errors.Join(a.Problems...), tc.problem)
			}
		})
	}
}

func tarOf(t testing.TB, members ...member) []byte {
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, m := range members {
		require.NoError(t, w.WriteHeader(&tar.Header{Name: m.name, Mode: 0o644, Size: int64(len(m.data)), Typeflag: tar.TypeReg}))
		_, err := w.Write([]byte(m.data))
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	return buf.Bytes()
}

func TestLegacyTorchTar(t *testing.T) {
	cases := []struct {
		name    string
		data    []byte
		parts   []string
		problem string
	}{
		{
			"the members that torch.load unpickles", tarOf(t, member{"sys_info", "}q\x00.", 0}, member{"pickle", mal, 0}, member{"storages", mal + "\xa5\xa5", 0}, member{"README", "(text", 0}),
			[]string{"m.pt#sys_info pickle }q\x00.", "m.pt#pickle pickle " + mal, "m.pt#storages pickle " + mal + "\xa5\xa5"},
			"",
		},
		{"a cut archive", tarOf(t, member{"pickle", mal, 0}, member{"tensors", mal, 0})[:1030], []string{"m.pt#pickle pickle " + mal}, "the tar archive"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, got := parts(t, "m.pt", tc.data)
			assert.Equal(t, artifact.FormatTar, a.Format)
			assert.True(t, a.Container())
			assert.Equal(t, tc.parts, got)
			if tc.problem == "" {
				assert.Empty(t, a.Problems)
			} else {
				assert.ErrorContains(t, errors.Join(a.Problems...), tc.problem)
			}
		})
	}
}

// TestUnreadContainerIsAProblem gives a part whose first bytes show a
// format that the view does not read. The part is partly checked, never a
// clean pickle.
func TestUnreadContainerIsAProblem(t *testing.T) {
	p := artifact.Memory("m.pt", []byte("GGUF\x03\x00\x00\x00"))
	p.Format = artifact.FormatPickle
	a, err := Of(session(), p)
	require.NoError(t, err)
	assert.True(t, a.Container())
	assert.ErrorContains(t, errors.Join(a.Problems...), "vet does not read the gguf container")
}

func TestBrokenZipIsAProblem(t *testing.T) {
	data := zipOf(t, torch...)
	a, _ := parts(t, "m.pt", data[:len(data)-30])
	assert.ErrorContains(t, errors.Join(a.Problems...), "end of central directory")
}

// FuzzContainer reads random bytes as a container. The view must not
// panic. The members and the wrappers of one input decode to
// artifact.MaxDecoded bytes in all, and a buffer grows to twice its size,
// so the memory of one input stays under three times artifact.MaxDecoded
// whatever size the input claims.
func FuzzContainer(f *testing.F) {
	f.Add(zipOf(f, torch...))
	f.Add(zipOf(f, member{"b.npy", npy("|O", mal), zip.Deflate}))
	f.Add([]byte(bz2))
	f.Add(tarOf(f, member{"pickle", mal, 0}, member{"storages", mal + "\xa5", 0}))
	f.Add([]byte(npy("|O", mal)))
	f.Fuzz(func(t *testing.T, data []byte) {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		p := artifact.Memory("m.pt", data)
		p.Format = artifact.FormatPickle
		if a, err := Of(session(), p); err == nil {
			a.Parts(p)
		}
		runtime.ReadMemStats(&after)
		if used := after.TotalAlloc - before.TotalAlloc; used > 3*artifact.MaxDecoded {
			t.Fatalf("the view allocated %d bytes for an input of %d bytes", used, len(data))
		}
	})
}
