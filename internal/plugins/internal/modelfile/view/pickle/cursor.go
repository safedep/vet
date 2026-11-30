package pickle

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
)

// window is the size of one read of the stream.
const window = 64 << 10

// maxLine is the longest text line of a protocol 0 opcode.
const maxLine = 64 << 10

// cursor reads a stream through a buffer. Each ReadAt of the source charges
// the read budget once, so the cursor reads a window at a time, and a skip
// past the window starts a new window at the new offset.
type cursor struct {
	src  io.ReaderAt
	size int64
	pos  int64
	br   *bufio.Reader
	// at is the offset of the next byte in br.
	at int64
}

func (c *cursor) reader() *bufio.Reader {
	if c.br != nil && c.at == c.pos {
		return c.br
	}
	sr := io.NewSectionReader(c.src, c.pos, c.size-c.pos)
	if c.br == nil {
		c.br = bufio.NewReaderSize(sr, window)
	} else {
		c.br.Reset(sr)
	}
	c.at = c.pos
	return c.br
}

func (c *cursor) left() int64 { return c.size - c.pos }

// readErr names a read that ends early as a truncated stream, and keeps
// every other error, such as a budget error, for errors.As.
func (c *cursor) readErr(err error, n int64) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("the stream ends at %d, %d bytes short", c.pos, n)
	}
	return err
}

func (c *cursor) byte() (byte, error) {
	b, err := c.reader().ReadByte()
	if err != nil {
		return 0, c.readErr(err, 1)
	}
	c.pos++
	c.at++
	return b, nil
}

// peek returns the next n bytes, or fewer at the end of the source, and
// does not move past them.
func (c *cursor) peek(n int) ([]byte, error) {
	b, err := c.reader().Peek(n)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return b, nil
}

// read reads n bytes. The caller checks n against InlineMax first.
func (c *cursor) read(n int64) ([]byte, error) {
	if n < 0 || n > c.left() {
		return nil, fmt.Errorf("the stream ends at %d: a literal of %d bytes runs past the %d bytes left", c.pos, n, c.left())
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(c.reader(), b); err != nil {
		return nil, c.readErr(err, n)
	}
	c.pos += n
	c.at += n
	return b, nil
}

// uint reads a little-endian unsigned integer of n bytes.
func (c *cursor) uint(n int) (uint64, error) {
	var buf [8]byte
	if _, err := io.ReadFull(c.reader(), buf[:n]); err != nil {
		return 0, c.readErr(err, int64(n))
	}
	c.pos += int64(n)
	c.at += int64(n)
	var v uint64
	for i := n - 1; i >= 0; i-- {
		v = v<<8 | uint64(buf[i])
	}
	return v, nil
}

// skip moves past n bytes. It reads them only when they are in the
// window already.
func (c *cursor) skip(n int64) error {
	if n < 0 || n > c.left() {
		return fmt.Errorf("the stream ends at %d: %d bytes run past the %d bytes left", c.pos, n, c.left())
	}
	if c.br != nil && c.at == c.pos && n <= int64(c.br.Buffered()) {
		if _, err := c.br.Discard(int(n)); err != nil {
			return err
		}
		c.at += n
	}
	c.pos += n
	return nil
}

// line reads one line and drops its line break.
func (c *cursor) line() (string, error) {
	r := c.reader()
	var out []byte
	for {
		chunk, err := r.ReadSlice('\n')
		c.pos += int64(len(chunk))
		c.at += int64(len(chunk))
		if len(out)+len(chunk) > maxLine {
			return "", fmt.Errorf("a line at %d is over %d bytes", c.pos, maxLine)
		}
		out = append(out, chunk...)
		switch {
		case err == nil:
			return string(bytes.TrimSuffix(out, []byte("\n"))), nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			return "", c.readErr(err, 1)
		}
	}
}
