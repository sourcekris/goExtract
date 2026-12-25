package binread

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// ErrOutOfBounds is returned when a read or seek exceeds the backing slice/reader bounds.
var ErrOutOfBounds = errors.New("binread: out of bounds")

// Cursor provides bounds-checked binary header parsing over an io.ReaderAt.
type Cursor struct {
	r    io.ReaderAt
	size int64
	off  int64
}

// New creates a Cursor starting at offset 0 over r with total length size.
func New(r io.ReaderAt, size int64) *Cursor {
	if size < 0 {
		size = 0
	}
	return &Cursor{r: r, size: size}
}

func (c *Cursor) Offset() int64    { return c.off }
func (c *Cursor) Size() int64      { return c.size }
func (c *Cursor) Remaining() int64 { return c.size - c.off }

// SetOffset moves the cursor to an absolute byte offset within [0, size].
func (c *Cursor) SetOffset(off int64) error {
	if off < 0 || off > c.size {
		return fmt.Errorf("%w: offset %d outside [0..%d]", ErrOutOfBounds, off, c.size)
	}
	c.off = off
	return nil
}

// Skip advances the cursor by n bytes (n >= 0).
func (c *Cursor) Skip(n int64) error {
	if n < 0 || n > c.size-c.off {
		return fmt.Errorf("%w: skip %d at offset %d (size %d)", ErrOutOfBounds, n, c.off, c.size)
	}
	c.off += n
	return nil
}

// ReadInto fills p from the current offset and advances the cursor.
func (c *Cursor) ReadInto(p []byte) error {
	n := int64(len(p))
	if n > c.size-c.off {
		return fmt.Errorf("%w: need %d bytes at offset %d (size %d)", ErrOutOfBounds, n, c.off, c.size)
	}
	if n == 0 {
		return nil
	}
	if _, err := c.r.ReadAt(p, c.off); err != nil {
		return err
	}
	c.off += n
	return nil
}

// ReadBytes allocates and reads n bytes from the current offset.
func (c *Cursor) ReadBytes(n int) ([]byte, error) {
	if n < 0 || int64(n) > c.size-c.off {
		return nil, fmt.Errorf("%w: need %d bytes at offset %d (size %d)", ErrOutOfBounds, n, c.off, c.size)
	}
	if n == 0 {
		return nil, nil
	}
	buf := make([]byte, n)
	if err := c.ReadInto(buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// PeekBytes reads n bytes at the current offset without advancing the cursor.
func (c *Cursor) PeekBytes(n int) ([]byte, error) {
	if n < 0 || int64(n) > c.size-c.off {
		return nil, fmt.Errorf("%w: peek %d bytes at offset %d (size %d)", ErrOutOfBounds, n, c.off, c.size)
	}
	if n == 0 {
		return nil, nil
	}
	buf := make([]byte, n)
	if _, err := c.r.ReadAt(buf, c.off); err != nil {
		return nil, err
	}
	return buf, nil
}

func (c *Cursor) ReadU8() (uint8, error) {
	var b [1]byte
	if err := c.ReadInto(b[:]); err != nil {
		return 0, err
	}
	return b[0], nil
}

func (c *Cursor) ReadU16LE() (uint16, error) {
	var b [2]byte
	if err := c.ReadInto(b[:]); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint16(b[:]), nil
}

func (c *Cursor) ReadU16BE() (uint16, error) {
	var b [2]byte
	if err := c.ReadInto(b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b[:]), nil
}

func (c *Cursor) ReadU32LE() (uint32, error) {
	var b [4]byte
	if err := c.ReadInto(b[:]); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b[:]), nil
}

func (c *Cursor) ReadU32BE() (uint32, error) {
	var b [4]byte
	if err := c.ReadInto(b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b[:]), nil
}

func (c *Cursor) ReadU64LE() (uint64, error) {
	var b [8]byte
	if err := c.ReadInto(b[:]); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(b[:]), nil
}

func (c *Cursor) ReadU64BE() (uint64, error) {
	var b [8]byte
	if err := c.ReadInto(b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(b[:]), nil
}

func (c *Cursor) PeekU32LE() (uint32, error) {
	b, err := c.PeekBytes(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

func (c *Cursor) PeekU32BE() (uint32, error) {
	b, err := c.PeekBytes(4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b), nil
}

// ReadCString reads a NUL-terminated string up to maxLen bytes (excluding NUL).
func (c *Cursor) ReadCString(maxLen int) (string, error) {
	if maxLen <= 0 {
		return "", fmt.Errorf("%w: invalid maxLen %d", ErrOutOfBounds, maxLen)
	}
	buf := make([]byte, 0, min(maxLen, 64))
	for len(buf) <= maxLen {
		b, err := c.ReadU8()
		if err != nil {
			return "", err
		}
		if b == 0 {
			return string(buf), nil
		}
		if len(buf) == maxLen {
			return "", fmt.Errorf("%w: unterminated C string exceeding %d bytes", ErrOutOfBounds, maxLen)
		}
		buf = append(buf, b)
	}
	return "", ErrOutOfBounds
}

// Section returns a bounds-checked SectionReader for [off, off+n).
func (c *Cursor) Section(off, n int64) (*io.SectionReader, error) {
	if off < 0 || n < 0 || off > c.size || n > c.size-off {
		return nil, fmt.Errorf("%w: section [%d..%d] outside [0..%d]", ErrOutOfBounds, off, off+n, c.size)
	}
	return io.NewSectionReader(c.r, off, n), nil
}
