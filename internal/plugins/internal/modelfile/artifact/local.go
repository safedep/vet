package artifact

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
)

// maxBuffered is the largest file that Local reads whole from a file system
// with no random access, such as the git tree of the base commit.
const maxBuffered = 64 << 20

// Local returns the artifact of one model file of a file system, such as
// the target root or the base commit. It reads the first SniffLen bytes to
// classify the file. Those bytes do not charge a budget. A file that the
// file system cannot read at random and that is over 64 MiB is unread, so
// its scan is partly checked. Close the artifact after the scan.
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
	case info.Size() > maxBuffered:
		a.Unread = append(a.Unread, fmt.Sprintf("%s: the file system gives no random access, and the file has %d bytes, over the limit of %d", p, info.Size(), maxBuffered))
		return a, f.Close()
	default:
		data, err := io.ReadAll(io.LimitReader(f, maxBuffered))
		if err := errors.Join(err, f.Close()); err != nil {
			return nil, err
		}
		a.Parts = append(a.Parts, Memory(p, data))
		return a, nil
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
