package pickle

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// maxFramedRecords is the most pickle records that the view reads from one
// framed member. Each record is one stream of the analysis. A legacy torch
// tar has one record for each storage and each tensor.
const maxFramedRecords = 1 << 14

// framing is the record layout of the storages and the tensors members of
// the legacy tar format of torch.save, as _legacy_load of
// torch/serialization.py in PyTorch 2.5 reads them. A member starts with a
// pickle of the count of records. Each record is a pickle, then raw bytes
// that skip reads past. torch.load reads each pickle with pickle.load on
// an unbuffered file, so the raw bytes start right after STOP.
type framing struct {
	skip func(c *cursor, record value) error
	// views is true when a pickle of the storage views ends the member.
	views bool
}

// storageFraming reads the raw bytes of a storage: the count of elements
// as an int64, little-endian, then the data. The record is the tuple
// (key, location, storage type), and the storage type gives the size of
// an element.
var storageFraming = framing{skip: skipStorage, views: true}

// tensorFraming reads the raw bytes of a tensor: ndim as an int32, four
// bytes that torch skips, ndim sizes and ndim strides as int64, and the
// storage offset as an int64.
var tensorFraming = framing{skip: skipTensor}

// storageElementSizes are the element sizes of the storage types, as
// torch._utils._element_size gives them for the dtype of each type.
var storageElementSizes = map[string]int64{
	"DoubleStorage": 8, "FloatStorage": 4, "HalfStorage": 2, "BFloat16Storage": 2,
	"LongStorage": 8, "IntStorage": 4, "ShortStorage": 2, "CharStorage": 1, "ByteStorage": 1,
	"BoolStorage": 1, "ComplexDoubleStorage": 16, "ComplexFloatStorage": 8,
	"QUInt8Storage": 1, "QInt8Storage": 1, "QInt32Storage": 4, "QUInt4x2Storage": 1, "QUInt2x4Storage": 1,
}

func skipStorage(c *cursor, record value) error {
	t, ok := record.(vTuple)
	if !ok || len(t) != 3 {
		return errors.New("the storage record is not a tuple of a key, a location and a storage type")
	}
	g, ok := t[2].(vGlobal)
	size := storageElementSizes[g.ref.Name]
	if !ok || g.dynamic || g.ref.Module != "torch" && g.ref.Module != "torch.cuda" || size == 0 {
		return errors.New("the storage record names no storage type that vet knows")
	}
	n, err := c.uint(8)
	if err != nil {
		return err
	}
	if n > uint64(c.left())/uint64(size) {
		return fmt.Errorf("the storage claims %d elements of %d bytes, past the %d bytes left", n, size, c.left())
	}
	return c.skip(int64(n) * size)
}

func skipTensor(c *cursor, _ value) error {
	v, err := c.uint(4)
	if err != nil {
		return err
	}
	ndim := int64(int32(uint32(v)))
	if ndim < 0 || ndim > c.left()/16 {
		return fmt.Errorf("the tensor claims %d dimensions, and %d bytes are left", ndim, c.left())
	}
	return c.skip(4 + 16*ndim + 8)
}

// analyzeFramed reads the pickle records of a framed member, and skips the
// raw bytes between them. It stops at the first record that does not
// parse, and sets Problem, because it cannot find the records after it.
func analyzeFramed(r io.ReaderAt, size int64, lim Limits, f *framing) *Analysis {
	a := &Analysis{}
	if err := walkFramed(a, &env{lim: lim}, &cursor{src: r, size: size}, f); err != nil {
		a.Problem = fmt.Errorf("vet did not check the rest of the legacy torch member: %w", err)
	}
	return a
}

func walkFramed(a *Analysis, e *env, c *cursor, f *framing) error {
	record := func() (value, error) {
		if len(a.Streams) >= maxFramedRecords {
			return nil, fmt.Errorf("the member has more than %d pickle records", maxFramedRecords)
		}
		head, err := c.peek(2)
		switch {
		case err != nil:
			return nil, err
		case len(head) == 0:
			return nil, fmt.Errorf("the member ends at %d, before pickle record %d", c.pos, len(a.Streams)+1)
		case !startsPickle(head):
			return nil, fmt.Errorf("the bytes at %d do not start a pickle record", c.pos)
		}
		s, v := analyzeAt(e, c, 0)
		a.Streams = append(a.Streams, s)
		if !s.Complete {
			return nil, fmt.Errorf("the pickle record at %d does not end at STOP", s.Offset)
		}
		return v, nil
	}
	v, err := record()
	if err != nil {
		return err
	}
	n, err := count(v)
	if err != nil {
		return err
	}
	for range n {
		at := c.pos
		v, err := record()
		if err != nil {
			return err
		}
		if err := f.skip(c, v); err != nil {
			return fmt.Errorf("the raw bytes after the pickle record at %d: %w", at, err)
		}
	}
	if f.views {
		if _, err := record(); err != nil {
			return err
		}
	}
	if c.pos < c.size {
		a.TrailingOffset, a.TrailingBytes = c.pos, c.size-c.pos
	}
	return nil
}

// count returns the count of records that the first pickle of a member
// gives. A count over maxFramedRecords stops at the cap of record.
func count(v value) (int64, error) {
	i, ok := v.(vInt)
	if !ok {
		return 0, errors.New("the first pickle record of the member is not a count")
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(i)), 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("the count %.20s of the member is not a count of records", string(i))
	}
	return min(n, maxFramedRecords+1), nil
}
