package artifact

import (
	"errors"
	"fmt"
	"io"
	"sync/atomic"
)

// Limits are the most bytes and reads that the scan of one artifact makes.
type Limits struct {
	Bytes int64
	Reads int64
}

// MaxDecoded is the most bytes that the views of one artifact decode and
// hold, such as the inflated members of a zip. The read limits count only
// the bytes that a view reads from the file, and a small zip of highly
// compressed members decodes to many times its size.
const MaxDecoded = 256 << 20

// BudgetError is a read or a decode past a limit of the budget. A check
// that gets it leaves the part partly checked, never clean.
type BudgetError struct {
	// Limit is "bytes", "reads" or "decoded bytes".
	Limit string
	Max   int64
}

func (e *BudgetError) Error() string {
	return fmt.Sprintf("the model scan used its budget of %d %s", e.Max, e.Limit)
}

// Budget counts the bytes and the reads of the scan of one artifact. Every
// part of the artifact shares it.
type Budget struct {
	limits  Limits
	used    atomic.Int64
	reads   atomic.Int64
	decoded atomic.Int64
}

// NewBudget returns a budget with the limits.
func NewBudget(l Limits) *Budget { return &Budget{limits: l} }

// Used is the count of bytes that the scan read.
func (b *Budget) Used() int64 { return b.used.Load() }

// Reads is the count of reads that the scan made.
func (b *Budget) Reads() int64 { return b.reads.Load() }

func (b *Budget) charge(n int64) error {
	if b.reads.Add(1) > b.limits.Reads {
		return &BudgetError{Limit: "reads", Max: b.limits.Reads}
	}
	if b.used.Add(n) > b.limits.Bytes {
		return &BudgetError{Limit: "bytes", Max: b.limits.Bytes}
	}
	return nil
}

// Blob is the bytes of a part: random access, a size and the budget. A view
// reads through a bufio.Reader on a Section, because each ReadAt counts as
// one read.
type Blob struct {
	r      io.ReaderAt
	size   int64
	budget *Budget
}

// Size is the size of the part in bytes.
func (b *Blob) Size() int64 { return b.size }

// ReadAt reads from the part and charges the budget. It never reads past
// the size of the part.
func (b *Blob) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("read at negative offset %d", off)
	}
	if off >= b.size {
		return 0, io.EOF
	}
	short := false
	if rest := b.size - off; int64(len(p)) > rest {
		p, short = p[:rest], true
	}
	if err := b.budget.charge(int64(len(p))); err != nil {
		return 0, err
	}
	n, err := b.r.ReadAt(p, off)
	if err == nil && short {
		err = io.EOF
	}
	return n, err
}

// DecodedRoom is the count of bytes that the views of the artifact can
// still decode.
func (b *Blob) DecodedRoom() int64 {
	return max(MaxDecoded-b.budget.decoded.Load(), 0)
}

// Decoded charges n bytes that a view decoded and holds. A charge past
// MaxDecoded gives a *BudgetError and charges nothing.
func (b *Blob) Decoded(n int64) error {
	for {
		cur := b.budget.decoded.Load()
		if cur+n > MaxDecoded {
			return &BudgetError{Limit: "decoded bytes", Max: MaxDecoded}
		}
		if b.budget.decoded.CompareAndSwap(cur, cur+n) {
			return nil
		}
	}
}

// Section returns the bytes [off, off+n) of the blob as a blob on the same
// budget. The section ends at the end of the blob.
func (b *Blob) Section(off, n int64) *Blob {
	off = min(max(off, 0), b.size)
	n = min(max(n, 0), b.size-off)
	return &Blob{r: io.NewSectionReader(b.r, off, n), size: n, budget: b.budget}
}

// Bytes reads the whole part. A part over limit bytes is an error, so a
// view never loads a weights file by mistake.
func (b *Blob) Bytes(limit int64) ([]byte, error) {
	if b.size > limit {
		return nil, fmt.Errorf("the part has %d bytes, over the limit of %d", b.size, limit)
	}
	buf := make([]byte, b.size)
	n, err := b.ReadAt(buf, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf[:n], nil
}
