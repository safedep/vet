package artifact

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sync"
)

// maxSpooled is the largest file that Local reads through a temporary file
// when the file system gives no random access, such as the git tree of the
// base commit. The temporary file holds only the bytes up to the last byte
// that a view reads, so it stays small for a GGUF or a safetensors file.
// A zip, such as a torch file, needs its end, so its temporary file grows
// to the size of the file.
const maxSpooled = 16 << 30

// Local returns the artifact of one model file of a file system, such as
// the target root or the base commit. It reads the first SniffLen bytes to
// classify the file. Those bytes do not charge a budget. A file that the
// file system cannot read at random goes through a temporary file. Such a
// file over 16 GiB is unread, so its scan is partly checked. Close the
// artifact after the scan, which also removes the temporary file.
func Local(fsys fs.FS, p string) (*Artifact, error) {
	f, err := fsys.Open(p)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	a := &Artifact{Name: p}
	r, ok := f.(io.ReaderAt)
	switch {
	case ok:
		a.closers = append(a.closers, f)
	case info.Size() > maxSpooled:
		a.Unread = append(a.Unread, fmt.Sprintf("%s: the file system gives no random access, and the file has %d bytes, over the limit of %d", p, info.Size(), int64(maxSpooled)))
		return a, f.Close()
	default:
		s, err := newSpool(f, info.Size())
		if err != nil {
			return nil, errors.Join(err, f.Close())
		}
		r = s
		a.closers = append(a.closers, s)
	}
	head := make([]byte, min(SniffLen, info.Size()))
	if _, err := r.ReadAt(head, 0); err != nil && !errors.Is(err, io.EOF) {
		return nil, errors.Join(err, a.Close())
	}
	c := Classify(head, p)
	a.Parts = append(a.Parts, &Part{
		Kind: c.Kind, Format: c.Format, Named: c.Named, Dialect: c.Dialect, Size: info.Size(),
		Origin: Origin{Path: p, Offset: -1},
		open:   func() (io.ReaderAt, error) { return r, nil },
	})
	return a, nil
}

// spool gives random access to a stream. It copies the stream to a
// temporary file only as far as a read needs, so vet never holds the file
// in memory, and reads no byte of the stream past the last byte that a
// view needs.
type spool struct {
	mu   sync.Mutex
	src  io.ReadCloser
	tmp  *os.File
	n    int64
	size int64
}

func newSpool(src io.ReadCloser, size int64) (*spool, error) {
	tmp, err := os.CreateTemp("", "vet-model-")
	if err != nil {
		return nil, err
	}
	return &spool{src: src, tmp: tmp, size: size}, nil
}

func (s *spool) ReadAt(p []byte, off int64) (int, error) {
	if err := s.fill(min(off+int64(len(p)), s.size)); err != nil {
		return 0, err
	}
	return s.tmp.ReadAt(p, off)
}

// fill copies the stream to the temporary file up to the byte end. A
// stream that ends early leaves the file short, and a read past its end
// gives io.EOF.
func (s *spool) fill(end int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if end <= s.n {
		return nil
	}
	n, err := io.CopyN(s.tmp, s.src, end-s.n)
	s.n += n
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func (s *spool) Close() error {
	return errors.Join(s.src.Close(), s.tmp.Close(), os.Remove(s.tmp.Name()))
}
