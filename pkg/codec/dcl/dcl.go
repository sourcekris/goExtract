package dcl

import (
	"errors"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/bitreader"
	"github.com/sourcekris/goExtract/pkg/format"
)

// Native streaming PKWARE Data Compression Library (DCL Implode / "explode")
// decompressor, based on the public PKWARE DCL format specification described
// by Ben Rudiak-Gould and Mark Adler's blast reference.

var (
	// ErrHeader is returned when the 1-byte literal mode flag is not 0 or 1.
	ErrHeader = errors.New("dcl: invalid literal mode flag in header")
	// ErrDictionary is returned when the dictionary size byte is not 4, 5, or 6.
	ErrDictionary = errors.New("dcl: invalid dictionary size in header")
	// ErrDistanceTooFar is returned when a match references bytes before output start.
	ErrDistanceTooFar = errors.New("dcl: match distance exceeds output history")
	// ErrInvalidCode is returned when an invalid Huffman code is encountered.
	ErrInvalidCode = errors.New("dcl: invalid Huffman code in stream")
)

const (
	maxBits       = 13
	maxWindowSize = 4096
	windowMask    = maxWindowSize - 1
	endOfStream   = 519
)

type huffTable struct {
	count  [maxBits + 1]int16
	symbol []int16
}

var (
	literalTable  huffTable
	lengthTable   huffTable
	distanceTable huffTable

	// Base match lengths and extra-bit counts for length symbols 0..15.
	lenBase  = [16]int{3, 2, 4, 5, 6, 7, 8, 9, 10, 12, 16, 24, 40, 72, 136, 264}
	lenExtra = [16]int{0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8}
)

func init() {
	// Compact (count-1)<<4 | bitlen tables for the three static PKWARE DCL Huffman trees.
	litBitLen := []byte{
		11, 124, 8, 7, 28, 7, 188, 13, 76, 4, 10, 8, 12, 10, 12, 10, 8, 23, 8,
		9, 7, 6, 7, 8, 7, 6, 55, 8, 23, 24, 12, 11, 7, 9, 11, 12, 6, 7, 22, 5,
		7, 24, 6, 11, 9, 6, 7, 22, 7, 11, 38, 7, 9, 8, 25, 11, 8, 11, 9, 12,
		8, 12, 5, 38, 5, 38, 5, 11, 7, 5, 6, 21, 6, 10, 53, 8, 7, 24, 10, 27,
		44, 253, 253, 253, 252, 252, 252, 13, 12, 45, 12, 45, 12, 61, 12, 45,
		44, 173,
	}
	lenBitLen := []byte{2, 35, 36, 53, 38, 23}
	distBitLen := []byte{2, 20, 53, 230, 247, 151, 248}

	literalTable = buildTable(litBitLen, 256)
	lengthTable = buildTable(lenBitLen, 16)
	distanceTable = buildTable(distBitLen, 64)
}

func buildTable(rep []byte, numSyms int) huffTable {
	var lengths [256]int16
	sym := 0
	for _, b := range rep {
		cnt := int(b>>4) + 1
		blen := int16(b & 0x0f)
		for i := 0; i < cnt; i++ {
			lengths[sym] = blen
			sym++
		}
	}

	var h huffTable
	h.symbol = make([]int16, numSyms)
	for i := 0; i < sym; i++ {
		h.count[lengths[i]]++
	}

	var offs [maxBits + 1]int16
	for bits := 1; bits < maxBits; bits++ {
		offs[bits+1] = offs[bits] + h.count[bits]
	}
	for i := 0; i < sym; i++ {
		if l := lengths[i]; l != 0 {
			h.symbol[offs[l]] = int16(i)
			offs[l]++
		}
	}
	return h
}

func (h *huffTable) decode(br *bitreader.LSBReader) (int, error) {
	code := 0
	first := 0
	index := 0
	for length := 1; length <= maxBits; length++ {
		bit, err := br.ReadBit()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, err
		}
		// PKWARE DCL Huffman codes are stored bit-inverted LSB-first.
		code |= int(bit ^ 1)
		count := int(h.count[length])
		if code-count < first {
			return int(h.symbol[index+(code-first)]), nil
		}
		index += count
		first += count
		first <<= 1
		code <<= 1
	}
	return 0, ErrInvalidCode
}

type reader struct {
	br       *bitreader.LSBReader
	codedLit bool
	dictBits int

	window  [maxWindowSize]byte
	winPos  int
	winFull bool

	copyDist int
	copyRem  int

	eof bool
	err error
}

// NewReader returns a streaming reader that decompresses a PKWARE Data
// Compression Library (DCL Implode) stream from r.
func NewReader(r io.Reader) (io.ReadCloser, error) {
	br := bitreader.NewLSB(r)

	lit, err := br.ReadBits(8)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	if lit > 1 {
		return nil, ErrHeader
	}

	dict, err := br.ReadBits(8)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	if dict < 4 || dict > 6 {
		return nil, ErrDictionary
	}

	return &reader{
		br:       br,
		codedLit: lit == 1,
		dictBits: int(dict),
	}, nil
}

func (d *reader) emitByte(b byte) {
	d.window[d.winPos] = b
	d.winPos++
	if d.winPos == maxWindowSize {
		d.winPos = 0
		d.winFull = true
	}
}

func (d *reader) readBitsStrict(n int) (uint32, error) {
	v, err := d.br.ReadBits(n)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return 0, io.ErrUnexpectedEOF
		}
		return 0, err
	}
	return v, nil
}

func (d *reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	n := 0
	for n < len(p) {
		if d.copyRem > 0 {
			src := (d.winPos - d.copyDist) & windowMask
			b := d.window[src]
			d.emitByte(b)
			p[n] = b
			n++
			d.copyRem--
			continue
		}
		if d.eof {
			if n > 0 {
				return n, nil
			}
			return 0, io.EOF
		}
		if d.err != nil {
			if n > 0 {
				return n, nil
			}
			return 0, d.err
		}

		isMatch, err := d.readBitsStrict(1)
		if err != nil {
			d.err = err
			if n > 0 {
				return n, nil
			}
			return 0, err
		}

		if isMatch == 0 {
			var lit byte
			if d.codedLit {
				sym, err := literalTable.decode(d.br)
				if err != nil {
					d.err = err
					if n > 0 {
						return n, nil
					}
					return 0, err
				}
				lit = byte(sym)
			} else {
				v, err := d.readBitsStrict(8)
				if err != nil {
					d.err = err
					if n > 0 {
						return n, nil
					}
					return 0, err
				}
				lit = byte(v)
			}
			d.emitByte(lit)
			p[n] = lit
			n++
			continue
		}

		lenSym, err := lengthTable.decode(d.br)
		if err != nil {
			d.err = err
			if n > 0 {
				return n, nil
			}
			return 0, err
		}
		extraVal, err := d.readBitsStrict(lenExtra[lenSym])
		if err != nil {
			d.err = err
			if n > 0 {
				return n, nil
			}
			return 0, err
		}
		copyLen := lenBase[lenSym] + int(extraVal)
		if copyLen == endOfStream {
			d.eof = true
			if n > 0 {
				return n, nil
			}
			return 0, io.EOF
		}

		distExtraBits := d.dictBits
		if copyLen == 2 {
			distExtraBits = 2
		}
		distSym, err := distanceTable.decode(d.br)
		if err != nil {
			d.err = err
			if n > 0 {
				return n, nil
			}
			return 0, err
		}
		distLow, err := d.readBitsStrict(distExtraBits)
		if err != nil {
			d.err = err
			if n > 0 {
				return n, nil
			}
			return 0, err
		}
		dist := (distSym << uint(distExtraBits)) + int(distLow) + 1
		if !d.winFull && dist > d.winPos {
			d.err = ErrDistanceTooFar
			if n > 0 {
				return n, nil
			}
			return 0, ErrDistanceTooFar
		}

		d.copyDist = dist
		d.copyRem = copyLen
	}

	return n, nil
}

func (d *reader) Close() error {
	return nil
}

type checkedReader struct {
	r          io.Reader
	name       string
	expectSize int64
	maxBytes   int64
	count      int64
}

func (c *checkedReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.count += int64(n)
	if c.count > c.maxBytes {
		return n, fmt.Errorf("dcl: %q: %w", c.name, archiveutil.ErrSizeLimitExceeded)
	}
	if c.expectSize >= 0 && c.count > c.expectSize {
		return n, fmt.Errorf("dcl: decoded size for %q exceeds expected %d bytes", c.name, c.expectSize)
	}
	if errors.Is(err, io.EOF) && c.expectSize >= 0 && c.count != c.expectSize {
		return n, fmt.Errorf("dcl: decoded size mismatch for %q (got %d, want %d)", c.name, c.count, c.expectSize)
	}
	return n, err
}

// ExtractEntry decompresses a DCL-Implode slice [offset, offset+cSize) from r,
// enforces member size bounds (and exact entry.Size when >= 0), and streams it to sink.
func ExtractEntry(r io.ReaderAt, offset, cSize int64, entry format.Entry, sink format.EntrySink) error {
	if entry.Size >= 0 {
		if _, err := archiveutil.CheckOutputSize(entry.Size, 0); err != nil {
			return fmt.Errorf("dcl: %q: %w", entry.Name, err)
		}
	}
	sr := io.NewSectionReader(r, offset, cSize)
	dec, err := NewReader(sr)
	if err != nil {
		return fmt.Errorf("dcl: init decoder for %q: %w", entry.Name, err)
	}
	cr := &checkedReader{
		r:          dec,
		name:       entry.Name,
		expectSize: entry.Size,
		maxBytes:   archiveutil.DefaultMaxMemberBytes,
	}
	werr := sink.WriteEntry(entry, cr)
	cerr := dec.Close()
	if werr != nil {
		return werr
	}
	if cerr != nil {
		return fmt.Errorf("dcl: close decoder for %q: %w", entry.Name, cerr)
	}
	return nil
}
