// Package bzip implements extraction for original Julian Seward BZip 0.1
// ("BZ01".."BZ09") arithmetic-coded BWT archives (predecessor to bzip2).
package bzip

import (
	"bytes"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for original BZip 0.1 ("BZ01".."BZ09") files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "bzip" }
func (f *Format) Name() string         { return "BZip (0.1)" }
func (f *Format) Extensions() []string { return []string{"bz"} }
func (f *Format) Headerless() bool     { return false }

var crc32Table [256]uint32

func init() {
	const poly = 0x04C11DB7
	for i := 0; i < 256; i++ {
		k := uint32(i) << 24
		for j := 0; j < 8; j++ {
			if k&0x80000000 != 0 {
				k = (k << 1) ^ poly
			} else {
				k <<= 1
			}
		}
		crc32Table[i] = k
	}
}

const (
	smallB = 26

	modelBasis  = 0
	model2_3    = 1
	model4_7    = 2
	model8_15   = 3
	model16_31  = 4
	model32_63  = 5
	model64_127 = 6
	model128_255 = 7

	valRunA   = 1
	valRunB   = 2
	valOne    = 3
	val2_3    = 4
	val4_7    = 5
	val8_15   = 6
	val16_31  = 7
	val32_63  = 8
	val64_127 = 9
	val128_255 = 10
	valEOB    = 11

	symRunA = 257
	symRunB = 258
	symEOB  = 259

	spotBasisStep = 8000
)

type arithModel struct {
	totFreq    uint32
	numSymbols int
	incValue   uint32
	noExceed   uint32
	freq       [258]uint32
}

func (m *arithModel) init(numSymbols int, incValue, noExceed uint32) {
	if incValue == 0 {
		m.totFreq = uint32(numSymbols)
		for i := 1; i <= numSymbols; i++ {
			m.freq[i] = 1
		}
	} else {
		m.totFreq = uint32(numSymbols) * incValue
		for i := 1; i <= numSymbols; i++ {
			m.freq[i] = incValue
		}
	}
	m.numSymbols = numSymbols
	m.incValue = incValue
	m.noExceed = noExceed
	m.freq[0] = 0
	m.freq[numSymbols+1] = 0
}

func (m *arithModel) update(sym int) {
	if m.incValue == 0 {
		return
	}
	m.totFreq += m.incValue
	m.freq[sym] += m.incValue
	if m.totFreq > m.noExceed {
		m.totFreq = 0
		for i := 1; i <= m.numSymbols; i++ {
			m.freq[i] = (m.freq[i] + 1) >> 1
			m.totFreq += m.freq[i]
		}
	}
}

type decoder struct {
	r        io.ReaderAt
	size     int64
	pos      int64
	readBuf  [4096]byte
	bufPos   int
	bufEnd   int
	bitBuf   uint64
	bitsLeft int

	bigR       uint32
	bigD       uint32
	models     [8]arithModel
	bogusModel arithModel

	blockLen  int
	last      int
	origPtr   int
	lastBlock bool
	crc       uint32

	block []byte
	ll    []byte
	zptr  []int32
	err   error
}

func (d *decoder) fillReadBuf() {
	if d.pos >= d.size {
		d.bufPos = 0
		d.bufEnd = 0
		return
	}
	avail := d.size - d.pos
	if avail > int64(len(d.readBuf)) {
		avail = int64(len(d.readBuf))
	}
	n, err := d.r.ReadAt(d.readBuf[:avail], d.pos)
	d.pos += int64(n)
	d.bufPos = 0
	d.bufEnd = n
	if err != nil && err != io.EOF {
		d.err = err
	}
}

func (d *decoder) readBits(n int) uint32 {
	if n == 0 || d.err != nil {
		return 0
	}
	for d.bitsLeft < n {
		if d.bufPos >= d.bufEnd {
			d.fillReadBuf()
			if d.bufEnd == 0 {
				// Arithmetic coder may read trailing zero-padding bits near EOF.
				d.bitBuf <<= 8
				d.bitsLeft += 8
				continue
			}
		}
		b := uint64(d.readBuf[d.bufPos])
		d.bufPos++
		d.bitBuf = (d.bitBuf << 8) | b
		d.bitsLeft += 8
	}
	d.bitsLeft -= n
	v := uint32((d.bitBuf >> uint(d.bitsLeft)) & ((uint64(1) << uint(n)) - 1))
	return v
}

func (d *decoder) startArith() {
	d.bigR = 1 << (smallB - 1)
	d.bigD = d.readBits(smallB)
}

func (d *decoder) arithDecodeSymbol(m *arithModel) int {
	if d.err != nil {
		return -1
	}
	smallT := m.totFreq
	if smallT == 0 {
		d.err = fmt.Errorf("bzip: zero frequency table")
		return -1
	}
	smallR := d.bigR / smallT
	if smallR == 0 {
		d.err = fmt.Errorf("bzip: arithmetic range underflow")
		return -1
	}
	target := d.bigD / smallR
	if smallT-1 < target {
		target = smallT - 1
	}

	sym := 0
	var smallH uint32
	for smallH <= target {
		sym++
		if sym > m.numSymbols {
			d.err = fmt.Errorf("bzip: arithmetic symbol out of bounds")
			return -1
		}
		smallH += m.freq[sym]
	}
	smallL := smallH - m.freq[sym]
	smallRxL := smallR * smallL
	d.bigD -= smallRxL

	if smallH < smallT {
		d.bigR = smallR * (smallH - smallL)
	} else {
		d.bigR -= smallRxL
	}

	bits := 0
	for d.bigR <= (1 << (smallB - 2)) {
		d.bigR <<= 1
		bits++
	}
	if bits > 0 {
		d.bigD = (d.bigD << uint(bits)) | d.readBits(bits)
	}
	return sym
}

func (d *decoder) getSymbol(m *arithModel) int {
	sym := d.arithDecodeSymbol(m)
	if d.err != nil {
		return -1
	}
	m.update(sym)
	return sym
}

func (d *decoder) getByte() byte {
	return byte(d.getSymbol(&d.bogusModel) - 1)
}

func (d *decoder) getUint32() uint32 {
	b0 := uint32(d.getByte())
	b1 := uint32(d.getByte())
	b2 := uint32(d.getByte())
	b3 := uint32(d.getByte())
	return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
}

func (d *decoder) initModels() {
	d.models[modelBasis].init(11, 12, 1000)
	d.models[model2_3].init(2, 4, 1000)
	d.models[model4_7].init(4, 3, 1000)
	d.models[model8_15].init(8, 3, 1000)
	d.models[model16_31].init(16, 3, 1000)
	d.models[model32_63].init(32, 3, 1000)
	d.models[model64_127].init(64, 2, 1000)
	d.models[model128_255].init(128, 1, 1000)
}

func (d *decoder) getMTFVal() int {
	switch d.getSymbol(&d.models[modelBasis]) {
	case valEOB:
		return symEOB
	case valRunA:
		return symRunA
	case valRunB:
		return symRunB
	case valOne:
		return 1
	case val2_3:
		return d.getSymbol(&d.models[model2_3]) + 2 - 1
	case val4_7:
		return d.getSymbol(&d.models[model4_7]) + 4 - 1
	case val8_15:
		return d.getSymbol(&d.models[model8_15]) + 8 - 1
	case val16_31:
		return d.getSymbol(&d.models[model16_31]) + 16 - 1
	case val32_63:
		return d.getSymbol(&d.models[model32_63]) + 32 - 1
	case val64_127:
		return d.getSymbol(&d.models[model64_127]) + 64 - 1
	case val128_255:
		return d.getSymbol(&d.models[model128_255]) + 128 - 1
	default:
		d.err = fmt.Errorf("bzip: invalid MTF basis symbol")
		return -1
	}
}

func (d *decoder) decodeMTF() {
	tmpOrigPtr := int32(d.getUint32())
	if d.err != nil {
		return
	}
	if tmpOrigPtr == 0 {
		d.err = fmt.Errorf("bzip: invalid origPtr 0")
		return
	}
	if tmpOrigPtr < 0 {
		d.origPtr = int(-tmpOrigPtr) - 1
	} else {
		d.origPtr = int(tmpOrigPtr) - 1
	}
	if d.origPtr < 0 || d.origPtr >= d.blockLen {
		d.err = fmt.Errorf("bzip: origPtr %d out of range [0,%d)", d.origPtr, d.blockLen)
		return
	}

	d.initModels()
	var yy [256]byte
	for i := 0; i < 256; i++ {
		yy[i] = byte(i)
	}

	d.last = -1
	limit := d.blockLen
	nextSym := d.getMTFVal()
	for d.err == nil {
		if nextSym == symEOB {
			d.lastBlock = tmpOrigPtr < 0
			return
		}
		if nextSym == symRunA || nextSym == symRunB {
			var n int
			bits := 31
			for nextSym == symRunA || nextSym == symRunB {
				bits--
				if bits == 0 {
					d.err = fmt.Errorf("bzip: RLE run overflow")
					return
				}
				n <<= 1
				if nextSym == symRunA {
					n |= 1
				}
				n++
				nextSym = d.getMTFVal()
				if d.err != nil {
					return
				}
			}
			for n > 0 {
				d.last++
				if d.last >= limit {
					d.err = fmt.Errorf("bzip: block size overflow during RLE")
					return
				}
				d.ll[d.last] = yy[0]
				n--
			}
			continue
		}
		if nextSym >= 1 && nextSym <= 255 {
			d.last++
			if d.last >= limit {
				d.err = fmt.Errorf("bzip: block size overflow")
				return
			}
			v := yy[nextSym]
			d.ll[d.last] = v
			copy(yy[1:nextSym+1], yy[0:nextSym])
			yy[0] = v
			nextSym = d.getMTFVal()
			continue
		}
		d.err = fmt.Errorf("bzip: invalid MTF symbol %d", nextSym)
		return
	}
}

func (d *decoder) undoBWT() {
	if d.last < 0 || d.origPtr > d.last {
		d.err = fmt.Errorf("bzip: invalid BWT state (origPtr=%d, last=%d)", d.origPtr, d.last)
		return
	}
	var cc [256]int32
	for i := 0; i <= d.last; i++ {
		c := d.ll[i]
		d.zptr[i] = cc[c]
		cc[c]++
	}
	var sum int32
	for ch := 0; ch < 256; ch++ {
		sum += cc[ch]
		cc[ch] = sum - cc[ch]
	}
	idx := int32(d.origPtr)
	for j := d.last; j >= 0; j-- {
		c := d.ll[idx]
		d.block[j] = c
		idx = d.zptr[idx] + cc[c]
	}
}

func (d *decoder) spotBlock() {
	pos := spotBasisStep
	delta := 1
	for pos < d.last {
		d.block[pos]--
		var newDelta int
		switch delta {
		case 3:
			newDelta = 1
		case 1:
			newDelta = 4
		case 4:
			newDelta = 5
		case 5:
			newDelta = 9
		case 9:
			newDelta = 2
		case 2:
			newDelta = 6
		case 6:
			newDelta = 7
		case 8:
			newDelta = 8
		case 7:
			newDelta = 3
		default:
			newDelta = 1
		}
		delta = newDelta
		pos += spotBasisStep + 17*(newDelta-5)
	}
}

func (d *decoder) unRLE(out *bytes.Buffer) {
	numBytes := d.last
	if d.lastBlock {
		if d.last < 0 || d.block[d.last] != 42 {
			d.err = fmt.Errorf("bzip: invalid end-of-stream marker")
			return
		}
		numBytes--
	}

	crc := d.crc
	emit := func(b byte) bool {
		if _, err := archiveutil.CheckOutputSize(int64(out.Len()+1), 0); err != nil {
			d.err = fmt.Errorf("bzip: %w", err)
			return false
		}
		out.WriteByte(b)
		crc = (crc << 8) ^ crc32Table[(crc>>24)^uint32(b)]
		return true
	}

	i := 0
	count := 0
	ch := 256
	for i <= numBytes {
		chPrev := ch
		ch = int(d.block[i])
		i++
		c := byte(ch)
		if !emit(c) {
			return
		}
		if ch != chPrev {
			count = 1
		} else {
			count++
			if count >= 4 {
				if i > numBytes {
					d.err = fmt.Errorf("bzip: truncated RLE repeat count")
					return
				}
				rep := int(d.block[i])
				i++
				for rep > 0 {
					if !emit(c) {
						return
					}
					rep--
				}
				count = 0
			}
		}
	}
	d.crc = crc
}

func parseHeader(r io.ReaderAt, size int64) (int, error) {
	if size < 12 {
		return 0, fmt.Errorf("bzip: file too short")
	}
	var hdr [4]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return 0, err
	}
	if hdr[0] != 'B' || hdr[1] != 'Z' || hdr[2] != '0' || hdr[3] < '1' || hdr[3] > '9' {
		return 0, fmt.Errorf("bzip: invalid signature")
	}
	level := int(hdr[3] - '0')
	blockLen := 100000 * level

	// Validate the arithmetic-coded first block's origPtr lies within [0, blockLen).
	d := &decoder{r: r, size: size, pos: 4, blockLen: blockLen}
	d.bogusModel.init(256, 0, 256)
	d.startArith()
	tmpOrigPtr := int32(d.getUint32())
	if d.err != nil || tmpOrigPtr == 0 {
		return 0, fmt.Errorf("bzip: invalid initial block header")
	}
	var origPtr int
	if tmpOrigPtr < 0 {
		origPtr = int(-tmpOrigPtr) - 1
	} else {
		origPtr = int(tmpOrigPtr) - 1
	}
	if origPtr < 0 || origPtr >= blockLen {
		return 0, fmt.Errorf("bzip: initial origPtr %d out of range", origPtr)
	}
	return level, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	level, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    fmt.Sprintf("BZ0%d", level),
	}
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "unpacked.bin"
	}
	if strings.HasSuffix(strings.ToLower(base), ".bz") && len(base) > 3 {
		return base[:len(base)-3]
	}
	return base + ".out"
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	level, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           -1,
		CompressedSize: size - 4,
		Method:         fmt.Sprintf("BZip-0.1 (BZ0%d)", level),
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	level, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	blockLen := 100000 * level
	d := &decoder{
		r:        r,
		size:     size,
		pos:      4,
		blockLen: blockLen,
		crc:      ^uint32(0),
		block:    make([]byte, blockLen),
		ll:       make([]byte, blockLen),
		zptr:     make([]int32, blockLen),
	}
	d.bogusModel.init(256, 0, 256)
	d.startArith()

	var out bytes.Buffer
	for !d.lastBlock {
		d.decodeMTF()
		if d.err != nil {
			return d.err
		}
		d.undoBWT()
		if d.err != nil {
			return d.err
		}
		d.spotBlock()
		if d.err != nil {
			return d.err
		}
		d.unRLE(&out)
		if d.err != nil {
			return d.err
		}
	}

	wantCRC := d.getUint32()
	if d.err != nil {
		return d.err
	}
	gotCRC := ^d.crc
	if gotCRC != wantCRC {
		return fmt.Errorf("bzip: CRC-32 mismatch (got 0x%08x, want 0x%08x)", gotCRC, wantCRC)
	}

	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(out.Len()),
		CompressedSize: size - 4,
		Method:         fmt.Sprintf("BZip-0.1 (BZ0%d)", level),
		CRC:            wantCRC,
		HasCRC:         true,
	}, bytes.NewReader(out.Bytes()))
}
