package stuffit

import (
	"errors"
	"fmt"
	"hash/crc32"
	"io"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/bitreader"
)

const (
	arsenicNumBits = 26
	arsenicOne     = 1 << (arsenicNumBits - 1)
	arsenicHalf    = 1 << (arsenicNumBits - 2)
)

type arithSymbol struct {
	symbol int
	freq   int
}

type arithModel struct {
	totalFreq  int
	increment  int
	freqLimit  int
	numSymbols int
	symbols    [128]arithSymbol
}

func initArithModel(firstSym, lastSym, increment, freqLimit int) arithModel {
	m := arithModel{
		increment:  increment,
		freqLimit:  freqLimit,
		numSymbols: lastSym - firstSym + 1,
	}
	for i := 0; i < m.numSymbols; i++ {
		m.symbols[i].symbol = i + firstSym
	}
	m.reset()
	return m
}

func (m *arithModel) reset() {
	m.totalFreq = m.increment * m.numSymbols
	for i := 0; i < m.numSymbols; i++ {
		m.symbols[i].freq = m.increment
	}
}

func (m *arithModel) bump(idx int) {
	m.symbols[idx].freq += m.increment
	m.totalFreq += m.increment
	if m.totalFreq > m.freqLimit {
		m.totalFreq = 0
		for i := 0; i < m.numSymbols; i++ {
			m.symbols[i].freq = (m.symbols[i].freq + 1) >> 1
			m.totalFreq += m.symbols[i].freq
		}
	}
}

type arithDecoder struct {
	br    *bitreader.MSBReader
	rng   int
	code  int
	eof   bool
}

func newArithDecoder(r io.Reader) *arithDecoder {
	d := &arithDecoder{
		br:  bitreader.NewMSB(r),
		rng: arsenicOne,
	}
	v := 0
	for i := 0; i < arsenicNumBits; i++ {
		b, err := d.br.ReadBit()
		if err != nil {
			b = 0
		}
		v = (v << 1) | int(b)
	}
	d.code = v
	return d
}

func (d *arithDecoder) nextSymbol(m *arithModel) (int, error) {
	if m.totalFreq <= 0 || d.rng < m.totalFreq {
		return 0, errors.New("stuffit/arsenic: invalid arithmetic range")
	}
	renorm := d.rng / m.totalFreq
	freq := d.code / renorm
	cum := 0
	n := 0
	for n < m.numSymbols-1 {
		if cum+m.symbols[n].freq > freq {
			break
		}
		cum += m.symbols[n].freq
		n++
	}
	symLow := cum
	symSize := m.symbols[n].freq
	symTot := m.totalFreq

	lowIncr := renorm * symLow
	d.code -= lowIncr
	if symLow+symSize == symTot {
		d.rng -= lowIncr
	} else {
		d.rng = symSize * renorm
	}

	for d.rng <= arsenicHalf {
		d.rng <<= 1
		b, err := d.br.ReadBit()
		if err != nil {
			b = 0
			d.eof = true
		}
		d.code = (d.code << 1) | int(b)
	}

	sym := m.symbols[n].symbol
	m.bump(n)
	return sym, nil
}

func (d *arithDecoder) nextBitString(m *arithModel, bits int) (uint32, error) {
	var res uint32
	for i := 0; i < bits; i++ {
		s, err := d.nextSymbol(m)
		if err != nil {
			return 0, err
		}
		if s != 0 {
			res |= 1 << uint(i)
		}
	}
	return res, nil
}

type mtfDecoder struct {
	table [256]byte
}

func (m *mtfDecoder) reset() {
	for i := 0; i < 256; i++ {
		m.table[i] = byte(i)
	}
}

func (m *mtfDecoder) decode(idx int) byte {
	b := m.table[idx]
	if idx > 0 {
		copy(m.table[1:idx+1], m.table[0:idx])
		m.table[0] = b
	}
	return b
}

func inverseBWT(block []byte) []uint32 {
	n := len(block)
	var counts [256]int
	for _, b := range block {
		counts[b]++
	}
	var starts [256]int
	sum := 0
	for i := 0; i < 256; i++ {
		starts[i] = sum
		sum += counts[i]
	}
	transform := make([]uint32, n)
	for i, b := range block {
		transform[starts[b]] = uint32(i)
		starts[b]++
	}
	return transform
}

// decodeArsenic decompresses StuffIt Method 15 (Arsenic: 26-bit adaptive
// arithmetic coding + MTF + BWT + optional randomization + RLE4 + IEEE CRC-32).
func decodeArsenic(r io.Reader, origLen int64) ([]byte, error) {
	if origLen == 0 {
		return []byte{}, nil
	}
	out, err := archiveutil.AllocOutput(origLen)
	if err != nil {
		return nil, err
	}

	dec := newArithDecoder(r)
	initModel := initArithModel(0, 1, 1, 256)
	selModel := initArithModel(0, 10, 8, 1024)
	mtfModels := [7]arithModel{
		initArithModel(2, 3, 8, 1024),
		initArithModel(4, 7, 4, 1024),
		initArithModel(8, 15, 4, 1024),
		initArithModel(16, 31, 4, 1024),
		initArithModel(32, 63, 2, 1024),
		initArithModel(64, 127, 2, 1024),
		initArithModel(128, 255, 1, 1024),
	}

	m0, err := dec.nextBitString(&initModel, 8)
	if err != nil {
		return nil, err
	}
	m1, err := dec.nextBitString(&initModel, 8)
	if err != nil {
		return nil, err
	}
	if m0 != 'A' || m1 != 's' {
		return nil, fmt.Errorf("stuffit/arsenic: invalid signature 0x%02X 0x%02X", m0, m1)
	}

	bbRaw, err := dec.nextBitString(&initModel, 4)
	if err != nil {
		return nil, err
	}
	blockBits := int(bbRaw) + 9
	blockSize := 1 << uint(blockBits)
	// Enforce archiveutil allocation ceiling on block + transform buffers.
	if _, err := archiveutil.CheckOutputSize(int64(blockSize)*5, 0); err != nil {
		return nil, fmt.Errorf("stuffit/arsenic: block size %d: %w", blockSize, err)
	}

	endOfBlocksSym, err := dec.nextSymbol(&initModel)
	if err != nil {
		return nil, err
	}
	endOfBlocks := endOfBlocksSym != 0

	block := make([]byte, blockSize)
	var mtf mtfDecoder
	var compCRC uint32
	hasCRC := false
	outPos := 0

	for !endOfBlocks && outPos < len(out) {
		mtf.reset()
		randSym, err := dec.nextSymbol(&initModel)
		if err != nil {
			return nil, err
		}
		randomized := randSym != 0
		tIdxRaw, err := dec.nextBitString(&initModel, blockBits)
		if err != nil {
			return nil, err
		}
		transformIdx := int(tIdxRaw)
		numBytes := 0

		for {
			sel, err := dec.nextSymbol(&selModel)
			if err != nil {
				return nil, err
			}
			if sel == 0 || sel == 1 {
				zeroState := 1
				zeroCount := 0
				for sel < 2 {
					if sel == 0 {
						zeroCount += zeroState
					} else {
						zeroCount += 2 * zeroState
					}
					if zeroCount > blockSize-numBytes {
						return nil, errors.New("stuffit/arsenic: zero-run overflows block")
					}
					zeroState <<= 1
					sel, err = dec.nextSymbol(&selModel)
					if err != nil {
						return nil, err
					}
				}
				zByte := mtf.decode(0)
				for i := 0; i < zeroCount; i++ {
					block[numBytes+i] = zByte
				}
				numBytes += zeroCount
			}

			if sel == 10 {
				break
			}
			var sym int
			if sel == 2 {
				sym = 1
			} else if sel >= 3 && sel <= 9 {
				sym, err = dec.nextSymbol(&mtfModels[sel-3])
				if err != nil {
					return nil, err
				}
			} else {
				return nil, fmt.Errorf("stuffit/arsenic: invalid selector %d", sel)
			}

			if numBytes >= blockSize {
				return nil, errors.New("stuffit/arsenic: block overflow")
			}
			block[numBytes] = mtf.decode(sym)
			numBytes++
		}

		if numBytes == 0 || transformIdx >= numBytes {
			return nil, errors.New("stuffit/arsenic: invalid BWT primary index")
		}

		selModel.reset()
		for i := range mtfModels {
			mtfModels[i].reset()
		}

		endSym, err := dec.nextSymbol(&initModel)
		if err != nil {
			return nil, err
		}
		if endSym != 0 {
			compCRC, err = dec.nextBitString(&initModel, 32)
			if err != nil {
				return nil, err
			}
			hasCRC = true
			endOfBlocks = true
		}

		transform := inverseBWT(block[:numBytes])

		count := 0
		var last byte
		randIdx := 0
		randCount := int(arsenicRandTable[0])

		for byteCount := 0; byteCount < numBytes && outPos < len(out); {
			transformIdx = int(transform[transformIdx])
			b := block[transformIdx]

			if randomized && randCount == byteCount {
				b ^= 1
				randIdx = (randIdx + 1) & 255
				randCount += int(arsenicRandTable[randIdx])
			}
			byteCount++

			if count == 4 {
				count = 0
				for r := 0; r < int(b) && outPos < len(out); r++ {
					out[outPos] = last
					outPos++
				}
			} else {
				if b == last {
					count++
				} else {
					count = 1
					last = b
				}
				out[outPos] = b
				outPos++
			}
		}
	}

	if outPos < len(out) {
		return nil, fmt.Errorf("stuffit/arsenic: truncated output (%d of %d bytes)", outPos, len(out))
	}
	if hasCRC {
		if got := crc32.ChecksumIEEE(out); got != compCRC {
			return nil, fmt.Errorf("stuffit/arsenic: CRC-32 mismatch (expected %08X, got %08X)", compCRC, got)
		}
	}
	return out, nil
}

var arsenicRandTable = [256]uint16{
	0xee, 0x56, 0xf8, 0xc3, 0x9d, 0x9f, 0xae, 0x2c,
	0xad, 0xcd, 0x24, 0x9d, 0xa6, 0x101, 0x18, 0xb9,
	0xa1, 0x82, 0x75, 0xe9, 0x9f, 0x55, 0x66, 0x6a,
	0x86, 0x71, 0xdc, 0x84, 0x56, 0x96, 0x56, 0xa1,
	0x84, 0x78, 0xb7, 0x32, 0x6a, 0x3, 0xe3, 0x2,
	0x11, 0x101, 0x8, 0x44, 0x83, 0x100, 0x43, 0xe3,
	0x1c, 0xf0, 0x86, 0x6a, 0x6b, 0xf, 0x3, 0x2d,
	0x86, 0x17, 0x7b, 0x10, 0xf6, 0x80, 0x78, 0x7a,
	0xa1, 0xe1, 0xef, 0x8c, 0xf6, 0x87, 0x4b, 0xa7,
	0xe2, 0x77, 0xfa, 0xb8, 0x81, 0xee, 0x77, 0xc0,
	0x9d, 0x29, 0x20, 0x27, 0x71, 0x12, 0xe0, 0x6b,
	0xd1, 0x7c, 0xa, 0x89, 0x7d, 0x87, 0xc4, 0x101,
	0xc1, 0x31, 0xaf, 0x38, 0x3, 0x68, 0x1b, 0x76,
	0x79, 0x3f, 0xdb, 0xc7, 0x1b, 0x36, 0x7b, 0xe2,
	0x63, 0x81, 0xee, 0xc, 0x63, 0x8b, 0x78, 0x38,
	0x97, 0x9b, 0xd7, 0x8f, 0xdd, 0xf2, 0xa3, 0x77,
	0x8c, 0xc3, 0x39, 0x20, 0xb3, 0x12, 0x11, 0xe,
	0x17, 0x42, 0x80, 0x2c, 0xc4, 0x92, 0x59, 0xc8,
	0xdb, 0x40, 0x76, 0x64, 0xb4, 0x55, 0x1a, 0x9e,
	0xfe, 0x5f, 0x6, 0x3c, 0x41, 0xef, 0xd4, 0xaa,
	0x98, 0x29, 0xcd, 0x1f, 0x2, 0xa8, 0x87, 0xd2,
	0xa0, 0x93, 0x98, 0xef, 0xc, 0x43, 0xed, 0x9d,
	0xc2, 0xeb, 0x81, 0xe9, 0x64, 0x23, 0x68, 0x1e,
	0x25, 0x57, 0xde, 0x9a, 0xcf, 0x7f, 0xe5, 0xba,
	0x41, 0xea, 0xea, 0x36, 0x1a, 0x28, 0x79, 0x20,
	0x5e, 0x18, 0x4e, 0x7c, 0x8e, 0x58, 0x7a, 0xef,
	0x91, 0x2, 0x93, 0xbb, 0x56, 0xa1, 0x49, 0x1b,
	0x79, 0x92, 0xf3, 0x58, 0x4f, 0x52, 0x9c, 0x2,
	0x77, 0xaf, 0x2a, 0x8f, 0x49, 0xd0, 0x99, 0x4d,
	0x98, 0x101, 0x60, 0x93, 0x100, 0x75, 0x31, 0xce,
	0x49, 0x20, 0x56, 0x57, 0xe2, 0xf5, 0x26, 0x2b,
	0x8a, 0xbf, 0xde, 0xd0, 0x83, 0x34, 0xf4, 0x17,
}
