package ain

import (
	"errors"
	"fmt"
	"io"
)

const (
	ain2NumLitDistSyms = 272 // 0..255 literals, 256..271 distance classes (0..15)
	ain2NumLenSyms     = 254 // 0..253 -> match length 3..256
	ain2NumMetaSyms    = 19  // 0..2 zero-RLE ops, 3..18 code lengths 1..16
	ain2MaxCodeLen     = 16
	ain2FastBits       = 8
	ain2FastSize       = 1 << ain2FastBits
	ain2FastMask       = ain2FastSize - 1
	ain2MaxWindow      = 32768
)

var (
	errInvalidHuffman = errors.New("ain: invalid huffman tree")
	errInvalidStream  = errors.New("ain: invalid compressed stream")
	errOutputTooLarge = errors.New("ain: decompressed output exceeds expected size")
)

// lsbBitReader reads bits least-significant-bit first from an in-memory buffer.
type lsbBitReader struct {
	data  []byte
	pos   int
	buf   uint32
	nbits int
}

func (b *lsbBitReader) ensure(n int) error {
	for b.nbits < n {
		if b.pos >= len(b.data) {
			return io.ErrUnexpectedEOF
		}
		b.buf |= uint32(b.data[b.pos]) << uint(b.nbits)
		b.pos++
		b.nbits += 8
	}
	return nil
}

func (b *lsbBitReader) readBits(n int) (uint16, error) {
	if n == 0 {
		return 0, nil
	}
	if err := b.ensure(n); err != nil {
		return 0, err
	}
	v := uint16(b.buf & ((1 << uint(n)) - 1))
	b.buf >>= uint(n)
	b.nbits -= n
	return v, nil
}

func (b *lsbBitReader) readBit() (uint16, error) {
	if b.nbits == 0 {
		if b.pos >= len(b.data) {
			return 0, io.ErrUnexpectedEOF
		}
		b.buf = uint32(b.data[b.pos])
		b.pos++
		b.nbits = 8
	}
	v := uint16(b.buf & 1)
	b.buf >>= 1
	b.nbits--
	return v, nil
}

// peekByte returns up to 8 upcoming bits (zero-padded at EOF) without consuming them.
func (b *lsbBitReader) peekByte() (uint8, int) {
	for b.nbits < 8 && b.pos < len(b.data) {
		b.buf |= uint32(b.data[b.pos]) << uint(b.nbits)
		b.pos++
		b.nbits += 8
	}
	return uint8(b.buf & ain2FastMask), b.nbits
}

func (b *lsbBitReader) drop(n int) {
	b.buf >>= uint(n)
	b.nbits -= n
}

// huffTable decodes AIN2 canonical Huffman codes delivered LSB-first.
// Codes of length <= 8 resolve in O(1) via fast; longer codes walk the binary tree.
type huffTable struct {
	// fast entry: low 11 bits = symbol, bits 11..15 = code length (1..8). Zero means slow path.
	fast  [ain2FastSize]uint16
	left  []int16
	right []int16
}

// buildHuffTable constructs an AIN2 canonical Huffman decoder from symbol code lengths.
// Per AINEXT.EXE's tree builder, symbols are assigned canonical codes in ascending
// code-length order and DESCENDING symbol order within equal lengths, with codeword
// bits emitted MSB-to-LSB into the LSB-first bitstream.
func buildHuffTable(lengths []uint8) (*huffTable, error) {
	var counts [ain2MaxCodeLen + 1]int
	for _, l := range lengths {
		if l > ain2MaxCodeLen {
			l = 0
		}
		counts[l]++
	}
	if counts[0] == len(lengths) {
		return nil, errInvalidHuffman
	}

	var kraft uint32
	for l := 1; l <= ain2MaxCodeLen; l++ {
		kraft += uint32(counts[l]) << uint(ain2MaxCodeLen-l)
	}
	if kraft != 1<<ain2MaxCodeLen {
		return nil, errInvalidHuffman
	}

	t := &huffTable{
		left:  make([]int16, 1, 64),
		right: make([]int16, 1, 64),
	}
	t.left[0] = -1
	t.right[0] = -1

	var code uint32
	prevLen := 0
	for l := 1; l <= ain2MaxCodeLen; l++ {
		if counts[l] == 0 {
			continue
		}
		code <<= uint(l - prevLen)
		prevLen = l
		for sym := len(lengths) - 1; sym >= 0; sym-- {
			if int(lengths[sym]) != l {
				continue
			}
			// Populate 8-bit fast table for short codes.
			if l <= ain2FastBits {
				rev := reverseBits(code, l)
				entry := uint16(sym) | uint16(l)<<11
				step := 1 << uint(l)
				for idx := int(rev); idx < ain2FastSize; idx += step {
					t.fast[idx] = entry
				}
			}
			// Populate full binary tree for all codes (used when length > 8 or near EOF).
			node := 0
			for bit := l - 1; bit >= 0; bit-- {
				b := (code >> uint(bit)) & 1
				if bit == 0 {
					leaf := int16(-(sym + 2))
					if b == 0 {
						t.left[node] = leaf
					} else {
						t.right[node] = leaf
					}
					break
				}
				var next int16
				if b == 0 {
					next = t.left[node]
				} else {
					next = t.right[node]
				}
				if next == -1 {
					next = int16(len(t.left))
					t.left = append(t.left, -1)
					t.right = append(t.right, -1)
					if b == 0 {
						t.left[node] = next
					} else {
						t.right[node] = next
					}
				}
				node = int(next)
			}
			code++
		}
	}

	return t, nil
}

func reverseBits(code uint32, n int) uint32 {
	var r uint32
	for i := 0; i < n; i++ {
		r = (r << 1) | (code & 1)
		code >>= 1
	}
	return r
}

func (t *huffTable) decode(br *lsbBitReader) (int, error) {
	peek, avail := br.peekByte()
	if avail == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	if entry := t.fast[peek]; entry != 0 {
		n := int(entry >> 11)
		if n <= avail {
			br.drop(n)
			return int(entry & 0x7FF), nil
		}
		return 0, io.ErrUnexpectedEOF
	}

	node := 0
	for {
		bit, err := br.readBit()
		if err != nil {
			return 0, err
		}
		var next int16
		if bit == 0 {
			next = t.left[node]
		} else {
			next = t.right[node]
		}
		if next == -1 {
			return 0, errInvalidStream
		}
		if next <= -2 {
			return int(-next - 2), nil
		}
		node = int(next)
	}
}

func readSmallTree(br *lsbBitReader) (*huffTable, error) {
	tailZeros, err := br.readBits(5)
	if err != nil {
		return nil, err
	}
	if int(tailZeros) > ain2NumMetaSyms {
		tailZeros = ain2NumMetaSyms
	}
	n := ain2NumMetaSyms - int(tailZeros)
	var lengths [ain2NumMetaSyms]uint8
	for i := 0; i < n; i++ {
		v, err := br.readBits(3)
		if err != nil {
			return nil, err
		}
		if v <= 6 {
			lengths[i] = uint8(v)
		} else {
			c := 7
			for {
				bit, err := br.readBit()
				if err != nil {
					return nil, err
				}
				if bit == 0 {
					break
				}
				c++
				if c > ain2MaxCodeLen {
					return nil, errInvalidHuffman
				}
			}
			lengths[i] = uint8(c)
		}
	}
	return buildHuffTable(lengths[:])
}

func readMainTree(br *lsbBitReader, numSyms int) (*huffTable, error) {
	meta, err := readSmallTree(br)
	if err != nil {
		return nil, err
	}
	tailZeros, err := br.readBits(9)
	if err != nil {
		return nil, err
	}
	if int(tailZeros) > numSyms {
		tailZeros = uint16(numSyms)
	}
	n := numSyms - int(tailZeros)
	lengths := make([]uint8, numSyms)
	for i := 0; i < n; {
		c, err := meta.decode(br)
		if err != nil {
			return nil, err
		}
		switch {
		case c > 2:
			lengths[i] = uint8(c - 2)
			i++
		case c == 0:
			lengths[i] = 0
			i++
		case c == 1:
			extra, err := br.readBits(4)
			if err != nil {
				return nil, err
			}
			rep := int(extra) + 3
			for k := 0; k < rep && i < n; k++ {
				lengths[i] = 0
				i++
			}
		default: // c == 2
			extra, err := br.readBits(9)
			if err != nil {
				return nil, err
			}
			rep := int(extra) + 20
			for k := 0; k < rep && i < n; k++ {
				lengths[i] = 0
				i++
			}
		}
	}
	return buildHuffTable(lengths)
}

// decodeAIN2 decompresses an AIN 2.x LZ77 + canonical Huffman stream.
// If maxOut >= 0, decoding fails immediately if output exceeds maxOut bytes.
func decodeAIN2(src []byte, maxOut int64) ([]byte, error) {
	br := &lsbBitReader{data: src}
	// Every AIN2 stream starts with 1 leading flag bit (discarded by AINEXT.EXE).
	if _, err := br.readBit(); err != nil {
		return nil, fmt.Errorf("ain: truncated stream prologue: %w", err)
	}

	var out []byte
	if maxOut > 0 && maxOut <= 1<<20 {
		out = make([]byte, 0, int(maxOut))
	}

	for {
		litDistTree, err := readMainTree(br, ain2NumLitDistSyms)
		if err != nil {
			return nil, fmt.Errorf("ain: literal/distance tree: %w", err)
		}
		lenTree, err := readMainTree(br, ain2NumLenSyms)
		if err != nil {
			return nil, fmt.Errorf("ain: length tree: %w", err)
		}

		for {
			sym, err := litDistTree.decode(br)
			if err != nil {
				return nil, fmt.Errorf("ain: decode symbol: %w", err)
			}
			if sym < 256 {
				if maxOut >= 0 && int64(len(out))+1 > maxOut {
					return nil, errOutputTooLarge
				}
				out = append(out, byte(sym))
				continue
			}

			d := sym - 256
			var distM1 int
			if d <= 1 {
				distM1 = d
			} else {
				extra, err := br.readBits(d - 1)
				if err != nil {
					return nil, fmt.Errorf("ain: distance extra bits: %w", err)
				}
				if extra == 0x3FFF {
					endFlag, err := br.readBit()
					if err != nil {
						return nil, fmt.Errorf("ain: block terminator flag: %w", err)
					}
					if endFlag != 0 {
						return out, nil
					}
					break // start next Huffman block
				}
				distM1 = (1 << uint(d-1)) | int(extra)
			}

			lenSym, err := lenTree.decode(br)
			if err != nil {
				return nil, fmt.Errorf("ain: decode length: %w", err)
			}
			matchLen := lenSym + 3
			if maxOut >= 0 && int64(len(out))+int64(matchLen) > maxOut {
				return nil, errOutputTooLarge
			}

			dist := distM1 + 1
			for k := 0; k < matchLen; k++ {
				var b byte
				if len(out) >= dist {
					b = out[len(out)-dist]
				}
				out = append(out, b)
			}
		}
	}
}
