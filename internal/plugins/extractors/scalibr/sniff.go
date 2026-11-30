package scalibr

import (
	"errors"
	"io"

	"github.com/google/osv-scalibr/extractor/filesystem"
)

// SniffLen is the count of bytes at the start of a file that Sniffed
// reads.
const SniffLen = 64

// Sniffer is an extractor that wants a file only for some first bytes,
// such as the model file extractor for a name that a renamed model can
// have.
type Sniffer interface {
	// Sniff reports whether Extract can give a manifest or a skip for the
	// file with the slash path p and the first bytes head. head holds up to
	// SniffLen bytes.
	Sniff(p string, head []byte) bool
}

// Sniffed returns the extractors of wanted that want the file with its
// first bytes. It reads the first SniffLen bytes with open only when an
// extractor of wanted is a Sniffer, so that a caller drops a file before
// it copies or hashes the file. When open or the read fails, Sniffed keeps
// each extractor, and the extraction meets and reports the same error.
func Sniffed(wanted []filesystem.Extractor, p string, open func() (io.ReadCloser, error)) []filesystem.Extractor {
	var head []byte
	read := false
	out := make([]filesystem.Extractor, 0, len(wanted))
	for _, e := range wanted {
		s, ok := sniffer(e)
		if !ok {
			out = append(out, e)
			continue
		}
		if !read {
			read = true
			var err error
			if head, err = readHead(open); err != nil {
				return wanted
			}
		}
		if s.Sniff(p, head) {
			out = append(out, e)
		}
	}
	return out
}

func readHead(open func() (io.ReadCloser, error)) ([]byte, error) {
	r, err := open()
	if err != nil {
		return nil, err
	}
	head := make([]byte, SniffLen)
	n, err := io.ReadFull(r, head)
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		err = nil
	}
	return head[:n], errors.Join(err, r.Close())
}

// sniffer returns the Sniffer of an extractor, also through a wrapper that
// has an Unwrap method.
func sniffer(e filesystem.Extractor) (Sniffer, bool) {
	for {
		if s, ok := e.(Sniffer); ok {
			return s, true
		}
		u, ok := e.(interface{ Unwrap() filesystem.Extractor })
		if !ok {
			return nil, false
		}
		e = u.Unwrap()
	}
}
