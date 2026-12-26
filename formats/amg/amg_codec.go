package amg

import (
	"errors"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
)

const (
	amgWindowHalf   = 0x7D03 // 32003 bytes per half (matching AMGC.EXE)
	amgWindowSize   = amgWindowHalf * 2
	amgMaxLitSyms   = 288 // 0..255 literals + 256..287 length codes
	amgMaxDistSyms  = 32
	amgMaxMetaSyms  = 16
	amgMaxCodeLen   = 16
	amgChunkMaxSize = 32000
)

var (
	errInvalidTree   = errors.New("amg: invalid huffman tree")
	errInvalidStream = errors.New("amg: invalid compressed stream")
)

type bitSpec struct {
	bits uint8
	base uint16
}

// Exact distance code table extracted from AMGC.EXE (0AA4:2847..2E2C).
// Final distance = base + readBits(bits) + 1.
var amgDistTable = [32]bitSpec{
	{0, 0}, {0, 1}, {0, 2}, {0, 3}, {0, 4},
	{1, 5}, {1, 7}, {2, 9}, {2, 13},
	{3, 17}, {3, 25}, {4, 33}, {4, 49},
	{5, 65}, {5, 97}, {6, 129}, {6, 193},
	{7, 257}, {7, 385}, {8, 513}, {8, 769},
	{9, 1025}, {9, 1537}, {10, 2049}, {10, 3073},
	{11, 4097}, {11, 6145}, {12, 8193}, {12, 12289},
	{13, 16385}, {13, 24577}, {15, 32769},
}

// Exact length code table extracted from AMGC.EXE (0AA4:2E2D..3371).
// Final match length = base + readBits(bits) + 2.
var amgLenTable = [32]bitSpec{
	{0, 0}, {0, 1}, {0, 2}, {0, 3}, {0, 4}, {0, 5}, {0, 6}, {0, 7},
	{1, 8}, {1, 10}, {1, 12}, {1, 14},
	{2, 16}, {2, 20}, {2, 24}, {2, 28},
	{3, 32}, {3, 40}, {3, 48}, {3, 56},
	{4, 64}, {4, 80}, {4, 96}, {4, 112},
	{5, 128}, {5, 160}, {5, 192}, {5, 224},
	{6, 256}, {7, 320}, {8, 448}, {15, 0},
}

// amgBitReader mirrors AMGC.EXE's exact (pos, bitMask) LSB-first bit reader.
// Matching AMGC.EXE's byte/bit cursor semantics is essential because AMGC
// unconditionally increments pos by 1 byte after each compressed chunk.
type amgBitReader struct {
	data []byte
	pos  int
	mask byte // 0x01, 0x02, ..., 0x80
}

func newAMGBitReader(data []byte, start int) *amgBitReader {
	return &amgBitReader{data: data, pos: start, mask: 1}
}

func (b *amgBitReader) readBit() (int, error) {
	if b.pos >= len(b.data) {
		return 0, io.ErrUnexpectedEOF
	}
	bit := 0
	if (b.data[b.pos] & b.mask) != 0 {
		bit = 1
	}
	b.mask <<= 1
	if b.mask == 0 {
		b.mask = 1
		b.pos++
	}
	return bit, nil
}

func (b *amgBitReader) readBits(n int) (uint16, error) {
	var val uint16
	for i := 0; i < n; i++ {
		bit, err := b.readBit()
		if err != nil {
			return 0, err
		}
		if bit != 0 {
			val |= 1 << uint(i)
		}
	}
	return val, nil
}

// amgHuffTree is a binary Huffman decoder matching AMGC.EXE's tree builder.
type amgHuffTree struct {
	zero []int16 // bit == 0 branch; negative leaf stored as -(sym + 2), -1 unset
	one  []int16 // bit == 1 branch
}

// buildAMGHuffTree constructs AMGC's canonical LSB-first Huffman tree from symbol
// code lengths (matching 0AA4:0A25 / 0C4E / 0E7F + tree insertion loops).
func buildAMGHuffTree(lengths []uint16) (*amgHuffTree, error) {
	minLen := uint16(0xFFFF)
	maxLen := uint16(0)
	active := 0
	singleSym := -1

	for sym, l := range lengths {
		if l == 0 {
			continue
		}
		if l > amgMaxCodeLen {
			return nil, errInvalidTree
		}
		active++
		singleSym = sym
		if l < minLen {
			minLen = l
		}
		if l > maxLen {
			maxLen = l
		}
	}
	if active == 0 {
		return nil, nil
	}

	codes := make([]uint16, len(lengths))
	if active == 1 {
		codes[singleSym] = 0
	} else {
		type pair struct {
			sym int
			len uint16
		}
		sorted := make([]pair, 0, active)
		for l := minLen; l <= maxLen; l++ {
			for sym, sl := range lengths {
				if sl == l {
					sorted = append(sorted, pair{sym: sym, len: sl})
				}
			}
		}
		var code uint32
		for i, p := range sorted {
			if code >= (1 << uint(p.len)) {
				return nil, errInvalidTree
			}
			// Bit-reverse code across p.len bits for LSB-first traversal.
			var rev uint16
			c := uint16(code)
			for b := uint16(0); b < p.len; b++ {
				rev = (rev << 1) | (c & 1)
				c >>= 1
			}
			codes[p.sym] = rev
			code++
			if i+1 < len(sorted) && sorted[i+1].len > p.len {
				code <<= uint(sorted[i+1].len - p.len)
			}
		}
	}

	t := &amgHuffTree{
		zero: make([]int16, 1, active*2),
		one:  make([]int16, 1, active*2),
	}
	t.zero[0] = -1
	t.one[0] = -1

	for sym, l := range lengths {
		if l == 0 {
			continue
		}
		code := codes[sym]
		node := 0
		for bit := uint16(0); bit < l; bit++ {
			b := (code >> bit) & 1
			if bit == l-1 {
				leaf := int16(-(sym + 2))
				if b == 0 {
					t.zero[node] = leaf
				} else {
					t.one[node] = leaf
				}
				break
			}
			var next int16
			if b == 0 {
				next = t.zero[node]
			} else {
				next = t.one[node]
			}
			if next == -1 {
				next = int16(len(t.zero))
				t.zero = append(t.zero, -1)
				t.one = append(t.one, -1)
				if b == 0 {
					t.zero[node] = next
				} else {
					t.one[node] = next
				}
			}
			node = int(next)
		}
	}
	return t, nil
}

func (t *amgHuffTree) decode(br *amgBitReader) (int, error) {
	if t == nil {
		return 0, errInvalidStream
	}
	node := 0
	for {
		bit, err := br.readBit()
		if err != nil {
			return 0, err
		}
		var next int16
		if bit == 0 {
			next = t.zero[node]
		} else {
			next = t.one[node]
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

var (
	amgSuperFastLitTree  *amgHuffTree
	amgSuperFastDistTree *amgHuffTree
)

func init() {
	// Fixed DEFLATE-like tables built by AMGC.EXE 0AA4:3567 for -ms (Super Fast).
	litLens := make([]uint16, amgMaxLitSyms)
	for i := 0; i <= 0x8F; i++ {
		litLens[i] = 8
	}
	for i := 0x90; i <= 0xFF; i++ {
		litLens[i] = 9
	}
	for i := 0x100; i <= 0x117; i++ {
		litLens[i] = 7
	}
	for i := 0x118; i <= 0x11F; i++ {
		litLens[i] = 8
	}
	distLens := make([]uint16, amgMaxDistSyms)
	for i := range distLens {
		distLens[i] = 5
	}
	var err error
	amgSuperFastLitTree, err = buildAMGHuffTree(litLens)
	if err != nil {
		panic(err)
	}
	amgSuperFastDistTree, err = buildAMGHuffTree(distLens)
	if err != nil {
		panic(err)
	}
}

func readDynamicTrees(br *amgBitReader) (litTree, distTree *amgHuffTree, err error) {
	// 1. Read 16-symbol meta code lengths (07CB:0B4A).
	metaCntBits, err := br.readBits(4)
	if err != nil {
		return nil, nil, err
	}
	metaCnt := int(metaCntBits) + 1
	var metaLens [amgMaxMetaSyms]uint16
	for i := 0; i < metaCnt; i++ {
		v, err := br.readBits(4)
		if err != nil {
			return nil, nil, err
		}
		metaLens[i] = v
	}
	metaTree, err := buildAMGHuffTree(metaLens[:])
	if err != nil {
		return nil, nil, err
	}

	// 2. Read distance tree lengths (07CB:0C3D).
	var distLens [amgMaxDistSyms]uint16
	distCnt, err := br.readBits(6)
	if err != nil {
		return nil, nil, err
	}
	if int(distCnt) > amgMaxDistSyms {
		return nil, nil, errInvalidTree
	}
	if distCnt > 0 {
		distOff, err := br.readBits(4)
		if err != nil {
			return nil, nil, err
		}
		for i := 0; i < int(distCnt); i++ {
			v, err := metaTree.decode(br)
			if err != nil {
				return nil, nil, err
			}
			if v != 0 {
				distLens[i] = uint16(v) + distOff
			}
		}
	}

	// 3. Read match-length symbol lengths [256..287] (07CB:0BA1).
	var litLens [amgMaxLitSyms]uint16
	lenCnt, err := br.readBits(6)
	if err != nil {
		return nil, nil, err
	}
	if int(lenCnt) > 32 {
		return nil, nil, errInvalidTree
	}
	if lenCnt > 0 {
		lenOff, err := br.readBits(4)
		if err != nil {
			return nil, nil, err
		}
		for i := 0; i < int(lenCnt); i++ {
			v, err := metaTree.decode(br)
			if err != nil {
				return nil, nil, err
			}
			if v != 0 {
				litLens[256+i] = uint16(v) + lenOff
			}
		}
	}

	// 4. Read literal symbol lengths [0..255] (07CB:0CD9).
	litCnt, err := br.readBits(9)
	if err != nil {
		return nil, nil, err
	}
	if int(litCnt) > 256 {
		return nil, nil, errInvalidTree
	}
	if litCnt > 0 {
		litOff, err := br.readBits(4)
		if err != nil {
			return nil, nil, err
		}
		for i := 0; i < int(litCnt); i++ {
			v, err := metaTree.decode(br)
			if err != nil {
				return nil, nil, err
			}
			if v != 0 {
				litLens[i] = uint16(v) + litOff
			}
		}
	}

	if distCnt > 0 {
		distTree, err = buildAMGHuffTree(distLens[:])
		if err != nil {
			return nil, nil, err
		}
	}
	litTree, err = buildAMGHuffTree(litLens[:])
	if err != nil {
		return nil, nil, err
	}
	return litTree, distTree, nil
}

// decompressAMG decodes an AMG compressed payload (supporting Store chunks,
// SuperFast -ms, and dynamic Fast/LessMem/Normal/Max -mf/-ml/-mn/-mm plus
// optional CR->CRLF text filtering) and returns the plaintext and its 4-byte
// per-chunk rotating XOR checksum.
// Decompress exposes the AMG block decompressor for closely related formats
// (such as SKY v1.15) that share Milen Georgiev's exact compression engine.
func Decompress(comp []byte, origSize int64, superFast bool) ([]byte, [4]byte, error) {
	return decompressAMG(comp, origSize, superFast)
}

func decompressAMG(comp []byte, origSize int64, superFast bool) ([]byte, [4]byte, error) {
	var csum [4]byte
	if origSize == 0 {
		return nil, csum, nil
	}
	initCap, err := archiveutil.CheckOutputSize(origSize, 0)
	if err != nil {
		return nil, csum, err
	}

	win := make([]byte, amgWindowSize)
	out := make([]byte, 0, initCap)
	inPos := 0

	for int64(len(out)) < origSize {
		if inPos+3 > len(comp) {
			return nil, csum, fmt.Errorf("amg: truncated chunk header at offset %d", inPos)
		}
		chunkType := comp[inPos]
		chunkLen := int(comp[inPos+1]) | int(comp[inPos+2])<<8
		inPos += 3

		if chunkLen > amgChunkMaxSize+3 {
			return nil, csum, fmt.Errorf("amg: invalid chunk length %d", chunkLen)
		}

		// Slide second half of window down into first half and zero sentinel byte
		// at 0x7D02, matching AMGC.EXE 07CB:2C09..2C2B.
		copy(win[:amgWindowHalf], win[amgWindowHalf:])
		win[amgWindowHalf-1] = 0

		expandCRLF := ((chunkType >> 1) & 1) != 0

		if chunkType == 0 {
			// Stored uncompressed chunk.
			if inPos+chunkLen > len(comp) {
				return nil, csum, fmt.Errorf("amg: truncated stored chunk")
			}
			copy(win[amgWindowHalf:amgWindowHalf+chunkLen], comp[inPos:inPos+chunkLen])
			inPos += chunkLen
		} else {
			br := newAMGBitReader(comp, inPos)
			var litTree, distTree *amgHuffTree
			var err error
			if superFast {
				litTree = amgSuperFastLitTree
				distTree = amgSuperFastDistTree
			} else {
				litTree, distTree, err = readDynamicTrees(br)
				if err != nil {
					return nil, csum, err
				}
			}

			outPos := amgWindowHalf
			outEnd := amgWindowHalf + chunkLen
			for outPos < outEnd {
				sym, err := litTree.decode(br)
				if err != nil {
					return nil, csum, err
				}
				if sym <= 0xFF {
					win[outPos] = byte(sym)
					outPos++
					continue
				}

				lenIdx := sym - 0x100
				if lenIdx >= len(amgLenTable) {
					return nil, csum, errInvalidStream
				}
				ls := amgLenTable[lenIdx]
				extraL, err := br.readBits(int(ls.bits))
				if err != nil {
					return nil, csum, err
				}
				matchLen := int(ls.base+extraL) + 2

				distIdx, err := distTree.decode(br)
				if err != nil {
					return nil, csum, err
				}
				if distIdx >= len(amgDistTable) {
					return nil, csum, errInvalidStream
				}
				ds := amgDistTable[distIdx]
				extraD, err := br.readBits(int(ds.bits))
				if err != nil {
					return nil, csum, err
				}
				dist := int(uint16(ds.base+extraD)) + 1

				if outPos+matchLen > len(win) || dist > outPos {
					return nil, csum, errInvalidStream
				}
				src := outPos - dist
				for k := 0; k < matchLen; k++ {
					win[outPos] = win[src+k]
					outPos++
				}
			}

			// Match AMGC.EXE 07CB:2C86: always advance cursor by +1 byte after chunk.
			inPos = br.pos + 1
		}

		// Emit chunk (with optional CR -> CRLF expansion) and update 4-byte XOR checksum.
		rawChunk := win[amgWindowHalf : amgWindowHalf+chunkLen]
		if expandCRLF {
			var idx int
			for _, b := range rawChunk {
				out = append(out, b)
				csum[idx&3] ^= b
				idx++
				if b == '\r' {
					out = append(out, '\n')
					csum[idx&3] ^= '\n'
					idx++
				}
				if int64(len(out)) > origSize {
					return nil, csum, fmt.Errorf("amg: expanded output exceeds original size %d", origSize)
				}
			}
		} else {
			if int64(len(out))+int64(len(rawChunk)) > origSize {
				return nil, csum, fmt.Errorf("amg: decompressed output exceeds original size %d", origSize)
			}
			for i, b := range rawChunk {
				csum[i&3] ^= b
			}
			out = append(out, rawChunk...)
		}
	}

	if int64(len(out)) != origSize {
		return nil, csum, fmt.Errorf("amg: size mismatch (got %d, want %d)", len(out), origSize)
	}
	return out, csum, nil
}
