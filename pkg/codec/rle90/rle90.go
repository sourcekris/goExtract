package rle90

import (
	"bufio"
	"errors"
	"io"
)

const escapeByte = 0x90

// Reader decodes a classic RLE90 (0x90 escape byte) stream.
// Rules:
//   - Byte b != 0x90 -> emit b, set last = b.
//   - 0x90 followed by 0x00 -> emit literal 0x90, set last = 0x90.
//   - In Type 2 mode (CP/M Crunch): 0x90 followed by 0x01 also emits literal 0x90.
//   - 0x90 followed by count n > 0 -> repeat last (n - 1) additional times.
type Reader struct {
	br     *bufio.Reader
	type2  bool
	last   byte
	repeat int
	done   bool
	err    error
}

// NewReader wraps r in a standard RLE90 decompressor.
func NewReader(r io.Reader) *Reader {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReader(r)
	}
	return &Reader{br: br}
}

// NewReaderType2 wraps r in a Type 2 RLE90 decompressor (used by CP/M Crunch),
// where 0x90 0x01 emits literal 0x90 in addition to 0x90 0x00.
func NewReaderType2(r io.Reader) *Reader {
	rd := NewReader(r)
	rd.type2 = true
	return rd
}

func (r *Reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n := 0
	for n < len(p) {
		if r.repeat > 0 {
			p[n] = r.last
			n++
			r.repeat--
			continue
		}
		if r.done {
			if n > 0 {
				return n, nil
			}
			return 0, io.EOF
		}
		if r.err != nil {
			if n > 0 {
				return n, nil
			}
			return 0, r.err
		}

		b, err := r.br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				r.done = true
				if n > 0 {
					return n, nil
				}
				return 0, io.EOF
			}
			r.err = err
			if n > 0 {
				return n, nil
			}
			return 0, err
		}

		if b != escapeByte {
			r.last = b
			p[n] = b
			n++
			continue
		}

		cnt, err := r.br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				r.done = true
				if n > 0 {
					return n, nil
				}
				return 0, io.EOF
			}
			r.err = err
			if n > 0 {
				return n, nil
			}
			return 0, err
		}

		if cnt == 0 || (r.type2 && cnt == 1) {
			r.last = escapeByte
			p[n] = escapeByte
			n++
		} else {
			// Last byte was already emitted once, so emit (cnt - 1) more times.
			r.repeat = int(cnt) - 1
		}
	}
	return n, nil
}
