package bitreader

import (
	"bufio"
	"fmt"
	"io"
)

// MSBReader reads bits MSB-first (most significant bit of each byte first).
type MSBReader struct {
	br        *bufio.Reader
	buf       uint64
	nbits     uint
	bytesRead int64
}

// NewMSB creates a new MSB-first bit reader over r.
func NewMSB(r io.Reader) *MSBReader {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReader(r)
	}
	return &MSBReader{br: br}
}

func (m *MSBReader) fill(n uint) error {
	for m.nbits < n {
		b, err := m.br.ReadByte()
		if err != nil {
			return err
		}
		m.bytesRead++
		m.buf = (m.buf << 8) | uint64(b)
		m.nbits += 8
	}
	return nil
}

// BytesConsumed returns the number of whole input bytes consumed by bit reads
// so far (excluding full bytes that were buffered ahead without being read).
func (m *MSBReader) BytesConsumed() int64 {
	return m.bytesRead - int64(m.nbits/8)
}

// ReadBit reads a single bit (0 or 1).
func (m *MSBReader) ReadBit() (uint32, error) {
	if m.nbits == 0 {
		if err := m.fill(1); err != nil {
			return 0, err
		}
	}
	m.nbits--
	return uint32((m.buf >> m.nbits) & 1), nil
}

// ReadBits reads n bits (0 <= n <= 32) MSB-first.
func (m *MSBReader) ReadBits(n int) (uint32, error) {
	if n == 0 {
		return 0, nil
	}
	if n < 0 || n > 32 {
		return 0, fmt.Errorf("bitreader: invalid bit count %d", n)
	}
	un := uint(n)
	if err := m.fill(un); err != nil {
		return 0, err
	}
	m.nbits -= un
	mask := (uint64(1) << un) - 1
	return uint32((m.buf >> m.nbits) & mask), nil
}

// PeekBits peeks at the next n bits (0 <= n <= 32) without consuming them.
// If EOF is reached before n bits are available, available bits are left-aligned
// and padded with trailing zero bits (useful for canonical Huffman lookup tables).
func (m *MSBReader) PeekBits(n int) (uint32, error) {
	if n == 0 {
		return 0, nil
	}
	if n < 0 || n > 32 {
		return 0, fmt.Errorf("bitreader: invalid peek bit count %d", n)
	}
	un := uint(n)
	for m.nbits < un {
		b, err := m.br.ReadByte()
		if err != nil {
			if err == io.EOF && m.nbits > 0 {
				pad := un - m.nbits
				mask := (uint64(1) << m.nbits) - 1
				return uint32((m.buf & mask) << pad), nil
			}
			return 0, err
		}
		m.buf = (m.buf << 8) | uint64(b)
		m.nbits += 8
	}
	mask := (uint64(1) << un) - 1
	return uint32((m.buf >> (m.nbits - un)) & mask), nil
}

// SkipBits discards n previously peeked or unread bits.
func (m *MSBReader) SkipBits(n int) error {
	if n == 0 {
		return nil
	}
	if n < 0 {
		return fmt.Errorf("bitreader: negative skip count %d", n)
	}
	for n > 0 {
		step := n
		if step > 32 {
			step = 32
		}
		if _, err := m.ReadBits(step); err != nil {
			return err
		}
		n -= step
	}
	return nil
}

// AlignByte discards remaining bits in the current partial byte.
func (m *MSBReader) AlignByte() {
	m.nbits &^= 7
}

// LSBReader reads bits LSB-first (least significant bit of each byte first).
type LSBReader struct {
	br    *bufio.Reader
	buf   uint64
	nbits uint
}

// NewLSB creates a new LSB-first bit reader over r.
func NewLSB(r io.Reader) *LSBReader {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReader(r)
	}
	return &LSBReader{br: br}
}

func (l *LSBReader) fill(n uint) error {
	for l.nbits < n {
		b, err := l.br.ReadByte()
		if err != nil {
			return err
		}
		l.buf |= uint64(b) << l.nbits
		l.nbits += 8
	}
	return nil
}

// ReadBit reads a single bit (0 or 1).
func (l *LSBReader) ReadBit() (uint32, error) {
	if l.nbits == 0 {
		if err := l.fill(1); err != nil {
			return 0, err
		}
	}
	bit := uint32(l.buf & 1)
	l.buf >>= 1
	l.nbits--
	return bit, nil
}

// ReadBits reads n bits (0 <= n <= 32) LSB-first.
func (l *LSBReader) ReadBits(n int) (uint32, error) {
	if n == 0 {
		return 0, nil
	}
	if n < 0 || n > 32 {
		return 0, fmt.Errorf("bitreader: invalid bit count %d", n)
	}
	un := uint(n)
	if err := l.fill(un); err != nil {
		return 0, err
	}
	mask := (uint64(1) << un) - 1
	v := uint32(l.buf & mask)
	l.buf >>= un
	l.nbits -= un
	return v, nil
}

// PeekBits peeks at the next n bits (0 <= n <= 32) without consuming them.
// On EOF with buffered bits remaining, missing high bits are zero-padded.
func (l *LSBReader) PeekBits(n int) (uint32, error) {
	if n == 0 {
		return 0, nil
	}
	if n < 0 || n > 32 {
		return 0, fmt.Errorf("bitreader: invalid peek bit count %d", n)
	}
	un := uint(n)
	for l.nbits < un {
		b, err := l.br.ReadByte()
		if err != nil {
			if err == io.EOF && l.nbits > 0 {
				mask := (uint64(1) << l.nbits) - 1
				return uint32(l.buf & mask), nil
			}
			return 0, err
		}
		l.buf |= uint64(b) << l.nbits
		l.nbits += 8
	}
	mask := (uint64(1) << un) - 1
	return uint32(l.buf & mask), nil
}

// SkipBits discards n bits.
func (l *LSBReader) SkipBits(n int) error {
	if n == 0 {
		return nil
	}
	if n < 0 {
		return fmt.Errorf("bitreader: negative skip count %d", n)
	}
	for n > 0 {
		step := n
		if step > 32 {
			step = 32
		}
		if _, err := l.ReadBits(step); err != nil {
			return err
		}
		n -= step
	}
	return nil
}

// AlignByte discards remaining bits in the current partial byte.
func (l *LSBReader) AlignByte() {
	rem := l.nbits & 7
	l.buf >>= rem
	l.nbits -= rem
}
