package sqx

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	sqxNMainV1    = 0x136
	sqxNMainV2    = 0x137
	sqxNPre       = 0x13
	sqxNLen       = 0x19
	sqxNDistV1    = 0x38
	sqxNDistV2    = 0x36
	sqxMaxLenPre  = 7
	sqxMaxLen     = 15
	sqxMaxDict    = 0x800000 // up to 8 MiB dictionary for SQX 2.0
	sqxOvershoot  = 0x10000

	// SQX extended compressor flags (from sqx_h.h).
	sqxExtFlagIA32  = 0x0002
	sqxExtFlagDelta = 0x0004

	sqxIA32Tag = 0xE8
	sqxImgMin  = int32(-0x80000000)
	sqxImgMax  = int32(0x7FFFFFFF)
)

type sqxFilter struct {
	ia32           bool
	imageSize      int32
	imageLastCount int32
}

// reImage reverses SQX's x86 E8 CALL relative-to-absolute address transform
// on each dictionary flush (ported from SQX1 SDK t_coder.c ReImage).
func (f *sqxFilter) reImage(buf []byte) {
	buflen := len(buf)
	if buflen < 0x100 {
		f.imageLastCount += int32(buflen)
		return
	}
	lastCount := f.imageLastCount
	imageSize := f.imageSize
	for i := 0; i < buflen-7; i++ {
		if buf[i] == sqxIA32Tag {
			absA := int32(binary.LittleEndian.Uint32(buf[i+1 : i+5]))
			if absA == sqxImgMin || absA == sqxImgMax {
				i += 4
				continue
			}
			pos := int32(i) + lastCount
			if absA > 0 && absA < imageSize {
				binary.LittleEndian.PutUint32(buf[i+1:i+5], uint32(absA-pos))
			} else if -absA < pos && -absA > 0 {
				binary.LittleEndian.PutUint32(buf[i+1:i+5], uint32(imageSize+absA))
			}
			i += 4
		}
	}
	f.imageLastCount += int32(buflen)
}

var (
	sqxL2Base  = [8]int{0, 4, 8, 16, 32, 64, 128, 192}
	sqxL2Extra = [8]int{2, 2, 3, 4, 5, 6, 6, 6}

	sqxL3Base  = [16]int{0, 1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384}
	sqxL3Extra = [16]int{0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}

	sqxLenBase  = [26]int{0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 16, 20, 24, 32, 40, 48, 64, 80, 96, 128, 160, 192, 224, 0, 0}
	sqxLenExtra = [26]int{0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 2, 3, 3, 3, 4, 4, 4, 5, 5, 5, 5, 5, 0, 0}

	sqxD48Base = []int{
		0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64,
		96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144,
		8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608, 262144, 327680, 393216,
		458752, 524288, 589824, 655360, 720896, 786432, 851968, 917504, 983040, 1048576,
	}
	sqxD48Extra = []int{
		0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11,
		11, 12, 12, 13, 13, 14, 14, 15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 0,
	}

	sqxD50Base = []int{
		0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64,
		96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144,
		8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608, 262144, 393216, 524288,
		655360, 786432, 917504, 1048576, 1179648, 1310720, 1441792, 1572864, 1703936, 1835008, 1966080, 2097152,
	}
	sqxD50Extra = []int{
		0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11,
		12, 12, 13, 13, 14, 14, 15, 15, 16, 16, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 0,
	}

	sqxD52Base = []int{
		0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96,
		128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192, 12288,
		16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608, 262144, 393216, 524288, 786432, 1048576, 1310720,
		1572864, 1835008, 2097152, 2359296, 2621440, 2883584, 3145728, 3407872, 3670016, 3932160, 4194304,
	}
	sqxD52Extra = []int{
		0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12,
		12, 13, 13, 14, 14, 15, 15, 16, 16, 17, 17, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 0,
	}

	sqxD54Base = []int{
		0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96,
		128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192, 12288,
		16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608, 262144, 393216, 524288, 786432, 1048576, 1572864,
		2097152, 2621440, 3145728, 3670016, 4194304, 4718592, 5242880, 5767168, 6291456, 6815744, 7340032, 7864320, 8388608,
	}
	sqxD54Extra = []int{
		0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12,
		12, 13, 13, 14, 14, 15, 15, 16, 16, 17, 17, 18, 18, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 0,
	}
)

type sqxBits struct {
	words     []byte
	wordCount int
	bitOff    int64
}

func (b *sqxBits) peek(count int) (uint32, bool) {
	word := int(b.bitOff >> 5)
	shift := uint(b.bitOff & 31)
	if word < 0 || word+1 >= b.wordCount {
		return 0, false
	}
	p := word << 2
	acc := binary.LittleEndian.Uint32(b.words[p:p+4]) << shift
	if shift != 0 {
		acc |= binary.LittleEndian.Uint32(b.words[p+4:p+8]) >> (32 - shift)
	}
	return acc >> uint((32-count)&31), true
}

func (b *sqxBits) get(count int) (uint32, bool) {
	v, ok := b.peek(count)
	if !ok {
		return 0, false
	}
	b.bitOff += int64(count)
	return v, true
}

type sqxHuff struct {
	count   int
	maxLen  int
	lengths []int
	lut     []uint16
}

func newSQXHuff(count, maxLen int) sqxHuff {
	return sqxHuff{
		count:   count,
		maxLen:  maxLen,
		lengths: make([]int, count),
		lut:     make([]uint16, 1<<uint(maxLen)),
	}
}

func (h *sqxHuff) build() bool {
	var counts [17]int
	var start [18]int
	var step [18]int
	lutSize := 1 << uint(h.maxLen)

	for i := 0; i < h.count; i++ {
		l := h.lengths[i]
		if l < 0 || l > 16 {
			return false
		}
		counts[l]++
	}
	for l := 1; l <= h.maxLen; l++ {
		start[l+1] = (start[l] + (counts[l] << uint(h.maxLen-l))) & 0xFFFF
	}
	if start[h.maxLen+1] != (lutSize & 0xFFFF) {
		return false
	}
	for l := 1; l <= h.maxLen; l++ {
		step[l] = 1 << uint(h.maxLen-l)
	}
	for i := range h.lut {
		h.lut[i] = 0
	}
	for sym := 0; sym < h.count; sym++ {
		l := h.lengths[sym]
		if l == 0 {
			continue
		}
		from := start[l]
		to := from + step[l]
		if from < 0 || to > lutSize {
			return false
		}
		for k := from; k < to; k++ {
			h.lut[k] = uint16(sym)
		}
		start[l] = to
	}
	return true
}

func (h *sqxHuff) decode(b *sqxBits) (int, bool) {
	idx, ok := b.peek(h.maxLen)
	if !ok || int(idx) >= len(h.lut) {
		return 0, false
	}
	sym := int(h.lut[idx])
	if sym >= h.count {
		return 0, false
	}
	l := h.lengths[sym]
	if l == 0 {
		return 0, false
	}
	b.bitOff += int64(l)
	return sym, true
}

func sqxReadLengthsPre(b *sqxBits, pre, tab *sqxHuff) bool {
	i := 0
	for i < tab.count {
		sym, ok := pre.decode(b)
		if !ok {
			return false
		}
		if sym < 0x10 {
			tab.lengths[i] = sym
			i++
		} else if sym == 0x10 {
			extra, ok := b.get(2)
			if !ok || i == 0 {
				return false
			}
			rep := int(extra) + 3
			for i < tab.count && rep > 0 {
				tab.lengths[i] = tab.lengths[i-1]
				i++
				rep--
			}
		} else {
			var extra uint32
			var ok bool
			var rep int
			if sym == 0x11 {
				extra, ok = b.get(3)
				rep = int(extra) + 3
			} else {
				extra, ok = b.get(7)
				rep = int(extra) + 11
			}
			if !ok {
				return false
			}
			for i < tab.count && rep > 0 {
				tab.lengths[i] = 0
				i++
				rep--
			}
		}
	}
	return tab.build()
}

func sqxReadLengthsDelta(b *sqxBits, tab *sqxHuff) bool {
	val, ok := b.get(4)
	if !ok {
		return false
	}
	cur := int(val)
	tab.lengths[0] = cur
	for i := 1; i < tab.count; i++ {
		bit, ok := b.get(1)
		if !ok {
			return false
		}
		if bit == 0 {
			tab.lengths[i] = cur
			continue
		}
		bit, ok = b.get(1)
		if !ok {
			return false
		}
		if bit == 0 {
			cur++
			tab.lengths[i] = cur
			continue
		}
		bit, ok = b.get(1)
		if !ok {
			return false
		}
		if bit == 1 {
			val, ok = b.get(4)
			if !ok {
				return false
			}
			cur = int(val)
			tab.lengths[i] = cur
			continue
		}
		bit, ok = b.get(1)
		if !ok {
			return false
		}
		if bit == 0 {
			cur--
			if cur < 0 {
				return false
			}
		} else {
			cur += 2
		}
		tab.lengths[i] = cur
	}
	return tab.build()
}

type sqxDecoder struct {
	window   []byte
	dictSize int
	pos      int
	lastLen  int
	lastDist int
	repIdx   uint32
	rep      [4]int

	pre        sqxHuff
	align      sqxHuff
	tableA     sqxHuff
	tableB     sqxHuff
	tableLen   sqxHuff
	tableDist  sqxHuff
	useAlign   bool

	ppm      ppmd8
	ppmReady bool
}

func newSQXDecoder() *sqxDecoder {
	d := &sqxDecoder{
		window:    make([]byte, sqxMaxDict),
		dictSize:  sqxMaxDict,
		pre:       newSQXHuff(sqxNPre, sqxMaxLenPre),
		align:     newSQXHuff(16, sqxMaxLenPre),
		tableA:    newSQXHuff(sqxNMainV2, sqxMaxLen),
		tableB:    newSQXHuff(sqxNMainV2, sqxMaxLen),
		tableLen:  newSQXHuff(sqxNLen, sqxMaxLen),
		tableDist: newSQXHuff(sqxNDistV1, sqxMaxLen),
	}
	d.ppm.construct()
	return d
}

func (d *sqxDecoder) readBlockHeader(b *sqxBits, isV2 bool) (count, mode, threshold int, ok bool) {
	bit, ok := b.get(1)
	if !ok || bit != 0 {
		// Direct/multimedia coder (bit==1) is not implemented.
		return 0, 0, 0, false
	}
	v, ok := b.get(15)
	if !ok {
		return 0, 0, 0, false
	}
	count = int(v)
	d.useAlign = false
	if isV2 {
		v, ok = b.get(1)
		if !ok {
			return 0, 0, 0, false
		}
		if v != 0 {
			d.useAlign = true
			bw, ok := b.get(4)
			if !ok || bw == 0 || bw > 7 {
				return 0, 0, 0, false
			}
			for i := 0; i < 16; i++ {
				lv, ok := b.get(int(bw))
				if !ok {
					return 0, 0, 0, false
				}
				d.align.lengths[i] = int(lv)
			}
			if !d.align.build() {
				return 0, 0, 0, false
			}
		}
	}
	bit, ok = b.get(1)
	if !ok {
		return 0, 0, 0, false
	}
	mode = int(bit)
	if mode == 1 {
		v, ok = b.get(9)
		if !ok {
			return 0, 0, 0, false
		}
		threshold = int(v)
		for i := 0; i < sqxNPre; i++ {
			v, ok = b.get(4)
			if !ok {
				return 0, 0, 0, false
			}
			d.pre.lengths[i] = int(v)
		}
		if !d.pre.build() ||
			!sqxReadLengthsPre(b, &d.pre, &d.tableA) ||
			!sqxReadLengthsPre(b, &d.pre, &d.tableB) ||
			!sqxReadLengthsDelta(b, &d.tableLen) ||
			!sqxReadLengthsDelta(b, &d.tableDist) {
			return 0, 0, 0, false
		}
		return count, mode, threshold, true
	}

	bit, ok = b.get(1)
	if !ok {
		return 0, 0, 0, false
	}
	if bit == 0 {
		for i := 0; i < sqxNPre; i++ {
			v, ok = b.get(4)
			if !ok {
				return 0, 0, 0, false
			}
			d.pre.lengths[i] = int(v)
		}
		if !d.pre.build() ||
			!sqxReadLengthsPre(b, &d.pre, &d.tableA) ||
			!sqxReadLengthsPre(b, &d.pre, &d.tableLen) ||
			!sqxReadLengthsPre(b, &d.pre, &d.tableDist) {
			return 0, 0, 0, false
		}
		return count, mode, 0, true
	}

	if !sqxReadLengthsDelta(b, &d.tableA) ||
		!sqxReadLengthsDelta(b, &d.tableLen) ||
		!sqxReadLengthsDelta(b, &d.tableDist) {
		return 0, 0, 0, false
	}
	return count, mode, 0, true
}

func (d *sqxDecoder) decode(packed []byte, origSize int, flags uint16, filter, exVer, method byte) ([]byte, error) {
	if method == 6 {
		if filter != 0 {
			return nil, fmt.Errorf("unsupported SQX PPMd preprocessor filter 0x%02X", filter)
		}
		if (flags & sqxFileFlagSolid) == 0 {
			d.ppmReady = false
		}
		out := make([]byte, origSize)
		if err := d.ppm.decodeSQX(&d.ppmReady, packed, out); err != nil {
			return nil, err
		}
		return out, nil
	}

	dictSize := 1 << uint(((int(flags)>>8)&0x0F)+15)
	if dictSize <= 0 || dictSize > sqxMaxDict {
		dictSize = sqxMaxDict
	}
	d.dictSize = dictSize

	if (flags & sqxFileFlagSolid) == 0 {
		d.lastLen = 0
		d.lastDist = 0
		d.repIdx = 0
		d.rep = [4]int{}
		d.pos = 0
	}
	if d.pos < 0 || d.pos >= sqxMaxDict {
		return nil, errors.New("invalid dictionary cursor")
	}

	isV2 := exVer >= 20
	if isV2 {
		d.tableA.count = sqxNMainV2
		d.tableB.count = sqxNMainV2
		d.tableDist.count = sqxNDistV2
	} else {
		d.tableA.count = sqxNMainV1
		d.tableB.count = sqxNMainV1
		d.tableDist.count = sqxNDistV1
	}

	distBase := sqxD48Base
	distExtra := sqxD48Extra
	dictKB := dictSize >> 10
	if dictKB == 0x800 {
		distBase = sqxD50Base
		distExtra = sqxD50Extra
	} else if dictKB == 0x1000 {
		distBase = sqxD52Base
		distExtra = sqxD52Extra
	} else if dictKB == 0x2000 {
		distBase = sqxD54Base
		distExtra = sqxD54Extra
	}

	padded := ((len(packed) + 3) &^ 3) + 16
	scratch := make([]byte, padded)
	copy(scratch, packed)
	bits := sqxBits{words: scratch, wordCount: padded / 4}

	var flt sqxFilter
	if filter != 0 {
		lo, ok1 := bits.get(8)
		hi, ok2 := bits.get(8)
		if !ok1 || !ok2 {
			return nil, errors.New("truncated SQX extended compressor flags")
		}
		extComp := uint16(lo) | (uint16(hi) << 8)
		if (extComp &^ sqxExtFlagIA32) != 0 {
			return nil, fmt.Errorf("unsupported SQX extended compressor flags 0x%04X", extComp)
		}
		if (extComp & sqxExtFlagIA32) != 0 {
			flt.ia32 = true
			flt.imageSize = int32(origSize)
		}
	}

	out := make([]byte, origSize)
	produced := 0
	flushed := 0
	outputCap := origSize + sqxOvershoot
	remaining := origSize
	count := 0
	mode := 0
	threshold := 0
	prev := 0
	mask := d.dictSize - 1

	flushOut := func() {
		end := produced
		if end > origSize {
			end = origSize
		}
		if end > flushed {
			if flt.ia32 {
				flt.reImage(out[flushed:end])
			}
			flushed = end
		}
	}

	repStart := 0x101
	len2Start := 0x105
	len3Start := 0x10D
	lenStart := 0x11C
	longLenSym := 0x134
	if isV2 {
		repStart = 0x102
		len2Start = 0x106
		len3Start = 0x10E
		lenStart = 0x11E
		longLenSym = 0x136
	}

	putByte := func(b byte) {
		d.window[d.pos] = b
		if produced < origSize {
			out[produced] = b
		}
		produced++
		d.pos++
		if d.pos >= d.dictSize {
			flushOut()
			d.pos = 0
		}
	}

	copyMatch := func(length, dist int) {
		d.rep[d.repIdx&3] = dist
		d.repIdx++
		for i := 0; i < length; i++ {
			b := d.window[(d.pos-dist)&mask]
			d.window[d.pos] = b
			if produced < origSize {
				out[produced] = b
			}
			produced++
			d.pos++
			if d.pos >= d.dictSize {
				flushOut()
				d.pos = 0
			}
		}
	}

	for remaining >= 1 {
		if produced > outputCap {
			return nil, errors.New("LZ output overflow")
		}
		if count == 0 {
			var ok bool
			count, mode, threshold, ok = d.readBlockHeader(&bits, isV2)
			if !ok {
				return nil, errors.New("invalid LZ block header")
			}
			prev = threshold
		}

		var sym int
		var ok bool
		if mode == 0 {
			sym, ok = d.tableA.decode(&bits)
		} else if prev < threshold+1 {
			sym, ok = d.tableA.decode(&bits)
			prev = sym
		} else {
			sym, ok = d.tableB.decode(&bits)
			prev = sym
		}
		if !ok {
			return nil, errors.New("LZ Huffman symbol decode failed")
		}
		count--

		if sym < 0x100 {
			putByte(byte(sym))
			remaining--
		} else if sym == 0x100 {
			if d.lastLen <= 0 {
				return nil, errors.New("repeat-last match before any match")
			}
			copyMatch(d.lastLen, d.lastDist)
			remaining -= d.lastLen
		} else if isV2 && sym == 0x101 {
			// SQX 2.0 shortrep: copy 1 byte from the most recent match distance.
			dist := d.rep[(d.repIdx-1)&3]
			if dist <= 0 {
				return nil, errors.New("shortrep before any match")
			}
			putByte(d.window[(d.pos-dist)&mask])
			remaining--
		} else if sym < len2Start {
			d.lastDist = d.rep[(d.repIdx-uint32(sym-repStart+1))&3]
			lenSym, ok := d.tableLen.decode(&bits)
			if !ok {
				return nil, errors.New("rep match length decode failed")
			}
			if lenSym == 0x18 {
				extra, ok := bits.get(14)
				if !ok {
					return nil, errors.New("truncated rep long length")
				}
				d.lastLen = int(extra) + 0x101
			} else {
				if lenSym < 0 || lenSym >= len(sqxLenBase) {
					return nil, errors.New("invalid rep length symbol")
				}
				l := sqxLenBase[lenSym]
				if sqxLenExtra[lenSym] > 0 {
					extra, ok := bits.get(sqxLenExtra[lenSym])
					if !ok {
						return nil, errors.New("truncated rep length extra bits")
					}
					l += int(extra)
				}
				l += 2
				minLen3 := 0x3FFF
				if isV2 {
					minLen3 = 0x7FFF
				}
				if d.lastDist > minLen3 {
					l++
				}
				if d.lastDist > 0x3FFFF {
					l++
				}
				d.lastLen = l
			}
			remaining -= d.lastLen
			copyMatch(d.lastLen, d.lastDist)
		} else if sym < len3Start {
			i := sym - len2Start
			dist := sqxL2Base[i]
			if sqxL2Extra[i] > 0 {
				extra, ok := bits.get(sqxL2Extra[i])
				if !ok {
					return nil, errors.New("truncated len-2 distance")
				}
				dist += int(extra)
			}
			remaining -= 2
			copyMatch(2, dist+1)
		} else if sym < lenStart {
			i := sym - len3Start
			dist := sqxL3Base[i]
			if sqxL3Extra[i] > 0 {
				extra, ok := bits.get(sqxL3Extra[i])
				if !ok {
					return nil, errors.New("truncated len-3 distance")
				}
				dist += int(extra)
			}
			remaining -= 3
			copyMatch(3, dist+1)
		} else {
			i := sym - lenStart
			var l int
			if sym == longLenSym {
				extra, ok := bits.get(14)
				if !ok {
					return nil, errors.New("truncated long length")
				}
				l = int(extra) + 0x101
			} else {
				if i < 0 || i >= len(sqxLenBase) {
					return nil, errors.New("invalid match length symbol")
				}
				l = sqxLenBase[i]
				if sqxLenExtra[i] > 0 {
					extra, ok := bits.get(sqxLenExtra[i])
					if !ok {
						return nil, errors.New("truncated length extra bits")
					}
					l += int(extra)
				}
				l += 4
			}
			distSym, ok := d.tableDist.decode(&bits)
			if !ok || distSym < 0 || distSym >= len(distBase) {
				return nil, errors.New("invalid distance symbol")
			}
			dist := distBase[distSym]
			eb := distExtra[distSym]
			if d.useAlign && eb >= 4 {
				if eb > 4 {
					extra, ok := bits.get(eb - 4)
					if !ok {
						return nil, errors.New("truncated aligned distance high bits")
					}
					dist += int(extra) << 4
				}
				low, ok := d.align.decode(&bits)
				if !ok {
					return nil, errors.New("aligned distance low bits decode failed")
				}
				dist += low
			} else if eb > 0 {
				extra, ok := bits.get(eb)
				if !ok {
					return nil, errors.New("truncated distance extra bits")
				}
				dist += int(extra)
			}
			dist++
			if sym != longLenSym && dist > 0x3FFFF {
				l++
			}
			remaining -= l
			copyMatch(l, dist)
		}
	}

	if produced < origSize {
		return nil, fmt.Errorf("LZ truncated output (%d < %d)", produced, origSize)
	}
	flushOut()
	return out, nil
}
