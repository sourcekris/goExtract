package lzhuf

import (
	"bufio"
	"errors"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/codec/bitreader"
	"github.com/sourcekris/goExtract/pkg/codec/ringbuf"
)

// LH5Variant selects window size and offset tree parameters for the static
// canonical Huffman LZH family (-lh4-, -lh5-, -lh6-, -lh7-, LHARK).
type LH5Variant int

const (
	VariantLH4 LH5Variant = iota
	VariantLH5
	VariantLH6
	VariantLH7
	VariantLHX
	VariantLHARK
)

// DecodeLZS decompresses LArc -lzs- (2 KiB MSB-first bitstream LZSS).
func DecodeLZS(r io.Reader, w io.Writer, origLen int64) error {
	const (
		winSize   = 2048
		startOff  = 17
		threshold = 2
	)
	rb := ringbuf.New(winSize, ' ', w, origLen)
	rb.Pos = winSize - startOff
	br := bitreader.NewMSB(r)

	for !rb.Done() {
		bit, err := br.ReadBit()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}
		if bit != 0 {
			b, err := br.ReadBits(8)
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return err
			}
			if err := rb.WriteByte(byte(b)); err != nil {
				return err
			}
		} else {
			pos, err := br.ReadBits(11)
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return err
			}
			length, err := br.ReadBits(4)
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return err
			}
			if err := rb.CopyFromAbs(int(pos), int(length)+threshold); err != nil {
				return err
			}
		}
	}
	return nil
}

// DecodeAFX decompresses Atari ST AFX -afx- (Okumura 4 KiB LZSS with spaces
// in [0..4077] and zeroes in [4078..4095], starting at position 4078).
// If r implements io.ByteReader it is read directly without over-buffering so
// callers can inspect the exact number of compressed bytes consumed.
func DecodeAFX(r io.Reader, w io.Writer, origLen int64) error {
	const winSize = 4096
	rb := ringbuf.New(winSize, ' ', w, origLen)
	for i := winSize - 18; i < winSize; i++ {
		rb.Buf[i] = 0
	}
	rb.Pos = winSize - 18

	br, ok := r.(io.ByteReader)
	if !ok {
		br = bufio.NewReader(r)
	}
	for !rb.Done() {
		flags, err := br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}
		for bit := 0; bit < 8 && !rb.Done(); bit++ {
			if (flags>>uint(bit))&1 != 0 {
				b, err := br.ReadByte()
				if err != nil {
					if errors.Is(err, io.EOF) {
						return nil
					}
					return err
				}
				if err := rb.WriteByte(b); err != nil {
					return err
				}
			} else {
				lo, err := br.ReadByte()
				if err != nil {
					if errors.Is(err, io.EOF) {
						return nil
					}
					return err
				}
				hi, err := br.ReadByte()
				if err != nil {
					if errors.Is(err, io.EOF) {
						return nil
					}
					return err
				}
				pos := int(lo) | (int(hi&0xf0) << 4)
				length := int(hi&0x0f) + 3
				if err := rb.CopyFromAbs(pos, length); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// DecodeLZ5 decompresses LArc -lz5- (4 KiB Okumura LZSS with LArc window preload).
func DecodeLZ5(r io.Reader, w io.Writer, origLen int64) error {
	const winSize = 4096
	rb := ringbuf.New(winSize, 0, w, origLen)

	// Standard LArc -lz5- history buffer initialization.
	wpos := 13
	for i := 1; i < 256; i++ {
		for k := 0; k < 13; k++ {
			rb.Buf[wpos] = byte(i)
			wpos++
		}
	}
	for i := 0; i < 256; i++ {
		rb.Buf[wpos] = byte(i)
		wpos++
	}
	for i := 255; i >= 0; i-- {
		rb.Buf[wpos] = byte(i)
		wpos++
	}
	wpos += 128
	for k := 0; k < 110; k++ {
		rb.Buf[wpos] = 0x20
		wpos++
	}
	for i := winSize - 18; i < winSize; i++ {
		rb.Buf[i] = 0
	}
	rb.Pos = winSize - 18

	br := bufio.NewReader(r)
	var flags byte
	var flagBits int

	for !rb.Done() {
		if flagBits == 0 {
			b, err := br.ReadByte()
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return err
			}
			flags = b
			flagBits = 8
		}
		isLit := (flags & 1) != 0
		flags >>= 1
		flagBits--

		if isLit {
			b, err := br.ReadByte()
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return err
			}
			if err := rb.WriteByte(b); err != nil {
				return err
			}
		} else {
			x0, err := br.ReadByte()
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return err
			}
			x1, err := br.ReadByte()
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return err
			}
			matchPos := (int(x1&0xf0) << 4) | int(x0)
			matchLen := int(x1&0x0f) + 3
			if err := rb.CopyFromAbs(matchPos, matchLen); err != nil {
				return err
			}
		}
	}
	return nil
}

// canonicalTree is a canonical MSB-first Huffman decoder built from code lengths.
type canonicalTree struct {
	single    bool
	singleVal int
	maxBits   int
	count     [17]int
	minCode   [17]int
	maxCode   [17]int
	valOffset [17]int
	symbols   []int
}

func buildCanonicalTree(lengths []int) (*canonicalTree, error) {
	t := &canonicalTree{}
	total := 0
	for _, l := range lengths {
		if l < 0 || l > 16 {
			return nil, fmt.Errorf("lzhuf: invalid Huffman code length %d", l)
		}
		if l > 0 {
			t.count[l]++
			if l > t.maxBits {
				t.maxBits = l
			}
			total++
		}
	}
	if total == 0 {
		return t, nil
	}

	t.symbols = make([]int, total)
	var offs [17]int
	idx := 0
	code := 0
	for bits := 1; bits <= t.maxBits; bits++ {
		t.minCode[bits] = code
		t.maxCode[bits] = code + t.count[bits] - 1
		t.valOffset[bits] = idx - code
		offs[bits] = idx
		idx += t.count[bits]
		code = (code + t.count[bits]) << 1
	}

	for sym, l := range lengths {
		if l > 0 {
			t.symbols[offs[l]] = sym
			offs[l]++
		}
	}
	return t, nil
}

func (t *canonicalTree) decode(br *bitreader.MSBReader) (int, error) {
	if t.single {
		return t.singleVal, nil
	}
	if t.maxBits == 0 {
		return 0, errors.New("lzhuf: decode from empty Huffman tree")
	}
	code := 0
	for bits := 1; bits <= t.maxBits; bits++ {
		b, err := br.ReadBit()
		if err != nil {
			return 0, err
		}
		code = (code << 1) | int(b)
		if t.count[bits] > 0 && code <= t.maxCode[bits] {
			return t.symbols[code+t.valOffset[bits]], nil
		}
	}
	return 0, errors.New("lzhuf: invalid Huffman code")
}

func readCodeLen(br *bitreader.MSBReader) (int, error) {
	n, err := br.ReadBits(3)
	if err != nil {
		return 0, err
	}
	length := int(n)
	if length == 7 {
		for {
			b, err := br.ReadBit()
			if err != nil {
				return 0, err
			}
			if b == 0 {
				break
			}
			length++
			if length > 16 {
				return 0, errors.New("lzhuf: code length exceeds 16")
			}
		}
	}
	return length, nil
}

func readSmallTree(br *bitreader.MSBReader, nbits int, maxCodes int, hasSkipAt3 bool) (*canonicalTree, error) {
	nc, err := br.ReadBits(nbits)
	if err != nil {
		return nil, err
	}
	ncodes := int(nc)
	if ncodes > maxCodes {
		return nil, fmt.Errorf("lzhuf: tree code count %d exceeds %d", ncodes, maxCodes)
	}
	if ncodes == 0 {
		v, err := br.ReadBits(nbits)
		if err != nil {
			return nil, err
		}
		return &canonicalTree{single: true, singleVal: int(v)}, nil
	}

	lengths := make([]int, maxCodes)
	for i := 0; i < ncodes; {
		l, err := readCodeLen(br)
		if err != nil {
			return nil, err
		}
		lengths[i] = l
		i++
		if hasSkipAt3 && i == 3 {
			skip, err := br.ReadBits(2)
			if err != nil {
				return nil, err
			}
			i += int(skip)
		}
	}
	return buildCanonicalTree(lengths)
}

func readLiteralsTree(br *bitreader.MSBReader, meta *canonicalTree, maxCodes int) (*canonicalTree, error) {
	nc, err := br.ReadBits(9)
	if err != nil {
		return nil, err
	}
	ncodes := int(nc)
	if ncodes > maxCodes {
		return nil, fmt.Errorf("lzhuf: literals count %d exceeds %d", ncodes, maxCodes)
	}
	if ncodes == 0 {
		v, err := br.ReadBits(9)
		if err != nil {
			return nil, err
		}
		return &canonicalTree{single: true, singleVal: int(v)}, nil
	}

	lengths := make([]int, maxCodes)
	for i := 0; i < ncodes; {
		x, err := meta.decode(br)
		if err != nil {
			return nil, err
		}
		switch x {
		case 0:
			i++
		case 1:
			extra, err := br.ReadBits(4)
			if err != nil {
				return nil, err
			}
			i += 3 + int(extra)
		case 2:
			extra, err := br.ReadBits(9)
			if err != nil {
				return nil, err
			}
			i += 20 + int(extra)
		default:
			lengths[i] = x - 2
			i++
		}
	}
	return buildCanonicalTree(lengths)
}

// DecodeLH5x decompresses static-Huffman LZH streams (-lh4-, -lh5-, -lh6-, -lh7-, LHARK).
// If stopOnZeroBlock is true (Zoo), a 0-code block stops decoding; otherwise (LHA) it means 65536 codes.
func DecodeLH5x(r io.Reader, w io.Writer, origLen int64, variant LH5Variant, fillByte byte, stopOnZeroBlock bool) error {
	var winSize, offBits, offMax int
	litMax := 510
	switch variant {
	case VariantLH4:
		winSize, offBits, offMax = 4096, 4, 14
	case VariantLH5:
		winSize, offBits, offMax = 8192, 4, 14
	case VariantLH6:
		winSize, offBits, offMax = 32768, 5, 16
	case VariantLH7:
		winSize, offBits, offMax = 65536, 5, 17
	case VariantLHX:
		winSize, offBits, offMax = 1<<20, 5, 20
	case VariantLHARK:
		winSize, offBits, offMax, litMax = 65536, 6, 32, 289
	default:
		return fmt.Errorf("lzhuf: unsupported variant %d", variant)
	}

	rb := ringbuf.New(winSize, fillByte, w, origLen)
	br := bitreader.NewMSB(r)

	for !rb.Done() {
		rawBlk, err := br.ReadBits(16)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}
		blockSize := int(rawBlk)
		if blockSize == 0 {
			if stopOnZeroBlock {
				break
			}
			blockSize = 65536
		}

		metaTree, err := readSmallTree(br, 5, 20, true)
		if err != nil {
			return err
		}
		litTree, err := readLiteralsTree(br, metaTree, litMax)
		if err != nil {
			return err
		}
		offTree, err := readSmallTree(br, offBits, offMax, false)
		if err != nil {
			return err
		}

		for rem := blockSize; rem > 0 && !rb.Done(); rem-- {
			code, err := litTree.decode(br)
			if err != nil {
				return err
			}
			if code < 256 {
				if err := rb.WriteByte(byte(code)); err != nil {
					return err
				}
				continue
			}

			var length int
			if variant == VariantLHARK && code >= 264 {
				if code < 288 {
					extraBits := (code - 260) / 4
					extra, err := br.ReadBits(extraBits)
					if err != nil {
						return err
					}
					length = ((4 + (code % 4)) << uint(extraBits)) + int(extra) + 3
				} else {
					length = 514
				}
			} else {
				length = code - 253
			}

			ocode, err := offTree.decode(br)
			if err != nil {
				return err
			}

			var offset int
			if variant == VariantLHARK {
				if ocode <= 3 {
					offset = ocode
				} else {
					extraBits := (ocode - 2) / 2
					extra, err := br.ReadBits(extraBits)
					if err != nil {
						return err
					}
					offset = ((2 + (ocode % 2)) << uint(extraBits)) + int(extra)
				}
			} else {
				if ocode <= 1 {
					offset = ocode
				} else {
					extraBits := ocode - 1
					extra, err := br.ReadBits(extraBits)
					if err != nil {
						return err
					}
					offset = (1 << uint(extraBits)) + int(extra)
				}
			}

			if err := rb.CopyFromDist(offset+1, length); err != nil {
				return err
			}
		}
	}

	return nil
}
