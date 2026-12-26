package imp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	impEmpty         = -0x120
	impSlack         = 0x200
	impLitSymbols    = 0x120
	impCLSymbols     = 0x15
	impBWTSymbols    = 0x102
	impMaxMultiplier = 0x1000000
	impMaxWindow     = 0x80000
	impMaxDict       = 0x20000000
	impMaxTable      = 512
	impMaxTree       = impLitSymbols * 2
)

var (
	impDistSizes   = [3]int{0x2A, 0x0E, 0x1C}
	impDistOffsets = [3]int{0x120, 0x14A, 0x158}

	impLenBase = [20]uint32{
		11, 13, 15, 17, 19, 23, 27, 31, 35, 43,
		51, 59, 67, 83, 99, 115, 131, 163, 195, 227,
	}
	impLenExtra = [20]uint8{
		1, 1, 1, 1, 2, 2, 2, 2, 3, 3,
		3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
	}
	impLenMask = [20]uint32{
		1, 1, 1, 1, 3, 3, 3, 3, 7, 7,
		7, 7, 15, 15, 15, 15, 31, 31, 31, 31,
	}

	impDistBase = [36]uint32{
		5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769,
		1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577, 32769, 49153,
		65537, 98305, 131073, 196609, 262145, 393217, 524289, 786433,
	}
	impDistExtra = [36]uint8{
		1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8,
		9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15, 16, 16, 17, 17, 18, 18,
	}
	impDistMask = [36]uint32{
		1, 1, 3, 3, 7, 7, 15, 15, 31, 31, 63, 63, 127, 127, 255, 255,
		511, 511, 1023, 1023, 2047, 2047, 4095, 4095, 8191, 8191, 16383, 16383,
		32767, 32767, 65535, 65535, 131071, 131071, 262143, 262143,
	}

	impWindows = [3][8]int{
		{0x8000, 0x10000, 0x12000, 0x18000, 0x1E000, 0x24000, 0x2A000, 0x30000},
		{0x8000, 0x10000, 0x12000, 0x18000, 0x1E000, 0x24000, 0x2A000, 0x30000},
		{0x8000, 0x20000, 0x30000, 0x40000, 0x50000, 0x60000, 0x70000, 0x80000},
	}
)

type impBits struct {
	data  []byte
	pos   int
	buf   uint32
	count int
	err   bool
}

func newIMPBits(data []byte, pos int) impBits {
	r := impBits{data: data, pos: pos}
	if pos < 0 || pos > len(data) {
		r.pos = len(data)
		r.err = true
	}
	return r
}

func (r *impBits) peek(bits int) uint32 {
	if r.count < 0 {
		r.err = true
		return 0
	}
	if r.count < bits {
		for r.count < 25 {
			var b uint32
			if r.pos < len(r.data) {
				b = uint32(r.data[r.pos])
			}
			r.pos++
			r.buf |= b << uint(r.count)
			r.count += 8
		}
	}
	return r.buf
}

func (r *impBits) drop(bits int) {
	r.count -= bits
	if bits >= 32 {
		r.buf = 0
	} else {
		r.buf >>= uint(bits)
	}
	if r.count < 0 {
		r.err = true
	}
}

func (r *impBits) get(bits int) uint32 {
	if bits <= 0 {
		return 0
	}
	var mask uint32 = 0xFFFFFFFF
	if bits < 32 {
		mask = (uint32(1) << uint(bits)) - 1
	}
	val := r.peek(bits) & mask
	r.drop(bits)
	return val
}

func (r *impBits) align() {
	r.drop(r.count & 7)
}

func (r *impBits) bytePos() int {
	return r.pos - (r.count >> 3)
}

type impHuff struct {
	table    [impMaxTable]int32
	tree     [impMaxTree]int32
	treeSize int
	bits     int
	count    int
}

func impMakeCodes(lengths []byte, count int, codes []uint32) {
	var counts [17]int
	var next [17]uint32
	for i := 0; i < count; i++ {
		if lengths[i] <= 16 {
			counts[lengths[i]]++
		}
	}
	counts[0] = 0
	var code uint32
	for b := 1; b < 17; b++ {
		code = (code + uint32(counts[b-1])) << 1
		next[b] = code
	}
	for i := 0; i < count; i++ {
		l := int(lengths[i])
		if l == 0 || l > 16 {
			codes[i] = 0
			continue
		}
		cur := next[l]
		next[l] = cur + 1
		var rev uint32
		for j := 0; j < l; j++ {
			rev = (rev << 1) | (cur & 1)
			cur >>= 1
		}
		codes[i] = rev
	}
}

func (h *impHuff) build(lengths []byte, bits, count int) bool {
	if count <= 0 || count > impLitSymbols {
		return false
	}
	size := 1 << uint(bits)
	if size > impMaxTable {
		return false
	}
	h.bits = bits
	h.count = count
	h.treeSize = count * 2
	for i := 0; i < size; i++ {
		h.table[i] = impEmpty
	}
	for i := 0; i < h.treeSize; i++ {
		h.tree[i] = impEmpty
	}

	var codes [impLitSymbols]uint32
	impMakeCodes(lengths, count, codes[:])

	node := 1
	for sym := 0; sym < count; sym++ {
		l := int(lengths[sym])
		if l == 0 || l > 16 {
			continue
		}
		span := 1 << uint(l)
		code := codes[sym]
		if size < span {
			rem := l - bits - 1
			idx := int(code & uint32(size-1))
			rest := code >> uint(bits)
			var cur, nxt int
			if h.table[idx] == impEmpty {
				h.table[idx] = int32(-node)
				cur = node
				nxt = node + 1
			} else {
				guard := 0
				cur = int(-h.table[idx])
				nxt = node
				if cur < 1 || cur >= count {
					return false
				}
				for h.tree[cur*2+int(rest&1)] >= 0 {
					cur = int(h.tree[cur*2+int(rest&1)])
					rest >>= 1
					rem--
					if cur < 1 || cur >= count {
						return false
					}
					guard++
					if guard > count {
						return false
					}
				}
			}
			for {
				node = nxt
				if rem == 0 {
					break
				}
				if rem < 0 || node >= count || cur < 1 || cur >= count {
					return false
				}
				h.tree[cur*2+int(rest&1)] = int32(node)
				rest >>= 1
				cur = node
				nxt = node + 1
				rem--
			}
			if cur < 1 || cur >= count {
				return false
			}
			h.tree[cur*2+int(rest&1)] = int32(-sym)
		} else {
			for c := int(code); c < size; c += span {
				h.table[c] = int32(sym)
			}
		}
	}
	return true
}

func (h *impHuff) decode(r *impBits) int {
	sym := int(h.table[int(r.peek(h.bits)&uint32((1<<uint(h.bits))-1))])
	if sym < 0 {
		if sym == impEmpty {
			return -1
		}
		rest := r.peek(16) >> uint(h.bits)
		sym = -sym
		for guard := 0; ; guard++ {
			if sym < 1 || sym*2+1 >= h.treeSize {
				return -1
			}
			sym = int(h.tree[sym*2+int(rest&1)])
			rest >>= 1
			if sym <= 0 {
				break
			}
			if guard > h.count {
				return -1
			}
		}
		if sym == impEmpty {
			return -1
		}
		sym = -sym
	}
	if sym < 0 || sym >= h.count {
		return -1
	}
	return sym
}

func impDefaultLengths(out []byte, window int) {
	for i := 0x00; i < 0xF4; i++ {
		out[i] = 8
	}
	for i := 0xF4; i < 0x105; i++ {
		out[i] = 9
	}
	out[0x100] = 0
	for i := 0x105; i < 0x10A; i++ {
		out[i] = 10
	}
	for i := 0x10A; i < 0x120; i++ {
		out[i] = 11
	}
	if window < 0x2001 {
		for i := 0x120; i < 0x124; i++ {
			out[i] = 4
		}
		for i := 0x124; i < 0x13C; i++ {
			out[i] = 5
		}
		for i := 0x13C; i < 0x14A; i++ {
			out[i] = 0
		}
	} else {
		for i := 0x120; i < 0x136; i++ {
			out[i] = 5
		}
		for i := 0x136; i < 0x14A; i++ {
			out[i] = 6
		}
	}
	for i := 0x14A; i < 0x158; i++ {
		out[i] = 4
	}
	out[0x14A] = 3
	out[0x14B] = 3
}

func impReadLengths(r *impBits, out []byte, stride, tables, window int) bool {
	if tables == 0 {
		if len(out) < 0x158 {
			return false
		}
		impDefaultLengths(out, window)
		return true
	}

	var codeLens [impCLSymbols]byte
	pos := 0
	mult := 1
	for pos < impCLSymbols {
		val := int(r.get(5))
		if r.err {
			return false
		}
		if val < 2 {
			pos += mult << uint(val)
			if mult < impMaxMultiplier {
				mult *= 2
			}
		} else {
			if val > 0x11 {
				return false
			}
			codeLens[pos] = byte(val - 1)
			pos++
			mult = 1
		}
	}

	var huff impHuff
	if !huff.build(codeLens[:], 6, impCLSymbols) {
		return false
	}

	end := stride * tables
	if end > len(out) {
		return false
	}

	prev := 0
	repMult := 1
	zeroMult := 1
	p := 0
	for p < end {
		sym := huff.decode(r)
		if sym < 0 {
			return false
		}
		r.drop(int(codeLens[sym]))
		if r.err {
			return false
		}
		if sym < 0x13 {
			if sym < 0x11 {
				if p >= stride && out[p-stride] != 0 {
					prev = int(out[p-stride])
				}
				prev += sym
				if prev > 0x10 {
					prev -= 0x11
				}
				out[p] = byte(prev)
				p++
				repMult = 1
				zeroMult = 1
			} else {
				run := zeroMult << uint(sym-0x11)
				for run > 0 && p < end {
					out[p] = 0
					p++
					run--
				}
				if zeroMult < impMaxMultiplier {
					zeroMult *= 2
				}
				repMult = 1
			}
		} else {
			run := repMult << uint(sym-0x13)
			for run > 0 && p < end {
				if p >= stride && out[p-stride] != 0 {
					prev = int(out[p-stride])
				}
				out[p] = byte(prev)
				p++
				run--
			}
			if repMult < impMaxMultiplier {
				repMult *= 2
			}
			zeroMult = 1
		}
	}
	return true
}

type impDeltaRec struct {
	pos  int
	dist int
}

func impDeltaApply(recs []impDeltaRec, buf []byte, total int) {
	for i, rec := range recs {
		if rec.dist == 0 {
			continue
		}
		from := rec.pos
		to := total
		if i+1 < len(recs) {
			to = recs[i+1].pos
		}
		if to > len(buf) {
			to = len(buf)
		}
		for p := from; p < to; p++ {
			if p < 0 {
				continue
			}
			var add byte
			if p-rec.dist >= 0 {
				add = buf[p-rec.dist]
			}
			buf[p] += add
		}
	}
}

func impDeltaUnapply(recs []impDeltaRec, buf []byte, dictLen, keep int) {
	low := dictLen - keep
	if low < 0 {
		low = 0
	}
	for i := len(recs) - 1; i >= 0; i-- {
		rec := recs[i]
		if rec.dist == 0 {
			continue
		}
		from := rec.pos
		if from < low {
			from = low
		}
		to := dictLen
		if i+1 < len(recs) {
			to = recs[i+1].pos
		}
		if to > len(buf) {
			to = len(buf)
		}
		for p := to - 1; p >= from; p-- {
			if p < 0 {
				break
			}
			var add byte
			if p-rec.dist >= 0 {
				add = buf[p-rec.dist]
			}
			buf[p] -= add
		}
		if rec.pos <= low {
			return
		}
	}
}

func impLZDecode(r *impBits, buf []byte, start, blockLen int, recs *[]impDeltaRec, applyFilter bool) (int, bool) {
	if applyFilter {
		*recs = (*recs)[:0]
	}
	if start < 0 || blockLen < 0 || start+blockLen > len(buf) {
		return 0, false
	}
	mode := int(r.get(2))
	if mode == 0 || mode > 3 {
		return 0, false
	}
	big := 0
	stride := 0x158
	if mode > 2 {
		big = 1
		stride = 0x174
	}
	tableCount := int(r.get(6))
	if r.err {
		return 0, false
	}

	alloc := 0x158
	if tableCount > 0 {
		alloc = stride * tableCount
	}
	if alloc > 0x00400000 {
		return 0, false
	}
	lengths := make([]byte, alloc+stride+impSlack)
	if !impReadLengths(r, lengths, stride, tableCount, start+blockLen) {
		return 0, false
	}

	var litHuff impHuff
	var distHuff [3]impHuff
	var distReady [3]bool
	litReady := false

	out := start
	end := start + blockLen
	pointer := -stride
	recent0, recent1 := 0, 0
	sym := 0x100
	if tableCount == 0 {
		tableCount = 1
	}

	for out < end {
		if sym == 0x100 {
			if tableCount == 0 {
				break
			}
			tableCount--
			pointer += stride
			if pointer < 0 || pointer+impLitSymbols > len(lengths) {
				return 0, false
			}
			if !litHuff.build(lengths[pointer:], 9, impLitSymbols) {
				return 0, false
			}
			litReady = true
			pointer += impLitSymbols
			for i := 0; i < mode; i++ {
				n := impDistSizes[i]
				if pointer < 0 || pointer+n > len(lengths) {
					return 0, false
				}
				if !distHuff[i].build(lengths[pointer:], 7, n) {
					return 0, false
				}
				distReady[i] = true
				pointer += n
			}
			pointer -= stride
		}
		if !litReady {
			return 0, false
		}

		sym = litHuff.decode(r)
		if sym < 0 {
			return 0, false
		}
		lenIdx := pointer + sym
		if lenIdx >= len(lengths) {
			return 0, false
		}
		if lenIdx >= 0 {
			r.drop(int(lengths[lenIdx]))
		}
		if r.err {
			return 0, false
		}

		if sym < 0x100 {
			buf[out] = byte(sym)
			out++
			continue
		}
		if sym == 0x100 {
			continue
		}

		var length int
		if sym < 0x10A {
			length = sym - 0xFF
		} else if sym < 0x11E {
			k := sym - 0x10A
			val := r.peek(5)
			r.drop(int(impLenExtra[k]))
			length = int((val & impLenMask[k]) + impLenBase[k])
		} else if sym == 0x11E {
			length = int(r.peek(15)&0x7FFF) + 0x103
			r.drop(15)
		} else {
			d3 := int(r.get(3))
			*recs = append(*recs, impDeltaRec{pos: out, dist: d3})
			continue
		}
		if r.err {
			return 0, false
		}

		which := 0
		if length == 2 {
			which = 1
		}
		if big != 0 && length == 3 {
			which += 2
		}
		if which < 0 || which > 2 || !distReady[which] {
			return 0, false
		}
		distSym := distHuff[which].decode(r)
		if distSym < 0 {
			return 0, false
		}
		distIdx := pointer + distSym + impDistOffsets[which]
		if distIdx >= len(lengths) {
			return 0, false
		}
		if distIdx >= 0 {
			r.drop(int(lengths[distIdx]))
		}
		if r.err {
			return 0, false
		}

		var dist int
		if distSym == 0 {
			dist = recent0
		} else if distSym == 1 {
			dist = recent1
			recent1 = recent0
			recent0 = dist
		} else if distSym < 6 {
			dist = distSym - 1
		} else {
			k := distSym - 6
			if k >= len(impDistExtra) {
				return 0, false
			}
			val := r.peek(18)
			r.drop(int(impDistExtra[k]))
			dist = int((val & impDistMask[k]) + impDistBase[k])
			recent1 = recent0
			recent0 = dist
		}
		if r.err {
			return 0, false
		}

		if dist >= 0 && dist <= out {
			for length > 0 && out < end {
				buf[out] = buf[out-dist]
				out++
				length--
			}
		}
	}

	if applyFilter {
		impDeltaApply(*recs, buf, start+blockLen)
	}
	return out - start, true
}

func impBWTDecode(r *impBits, buf []byte, start, blockLen int) bool {
	if start < 0 || blockLen < 0 || start+blockLen+1 > len(buf) || blockLen > 0x00FFFFFF {
		return false
	}
	add := r.get(8)
	tableCount := int(r.get(3))
	if r.err || tableCount < 1 {
		return false
	}

	rowStride := impBWTSymbols + impSlack
	huffs := make([]impHuff, tableCount)
	lengths := make([]byte, rowStride*tableCount)
	for i := 0; i < tableCount; i++ {
		row := lengths[i*rowStride : (i+1)*rowStride]
		if !impReadLengths(r, row, impBWTSymbols, 1, 0) {
			return false
		}
		if !huffs[i].build(row, 9, impBWTSymbols) {
			return false
		}
	}
	r.align()

	var mtf [256]byte
	var counts [256]int
	for i := 0; i < 256; i++ {
		mtf[i] = byte(i)
	}
	var sel [8]int
	for i := 0; i < 8; i++ {
		sel[i] = i
	}

	out := start
	end := start + blockLen + 1
	group := 0x32
	cur := 0
	runMult := 1
	primary := 0

	for out < end {
		if group == 0x32 {
			val := r.peek(tableCount)
			j := 0
			for (val & 1) != 0 {
				j++
				val >>= 1
				if j > tableCount {
					break
				}
			}
			if j >= tableCount {
				return false
			}
			r.drop(j + 1)
			cur = sel[j]
			for j > 0 {
				sel[j] = sel[j-1]
				j--
			}
			sel[0] = cur
			if cur < 0 || cur >= tableCount {
				return false
			}
			group = 0
			continue
		}
		group++

		sym := huffs[cur].decode(r)
		if sym < 0 {
			return false
		}
		r.drop(int(lengths[cur*rowStride+sym]))
		if r.err {
			return false
		}

		if sym < 2 {
			run := runMult << uint(sym)
			if out+run > end {
				run = end - out
			}
			b := mtf[0]
			counts[b] += run
			for k := 0; k < run; k++ {
				buf[out] = b
				out++
			}
			if runMult < impMaxMultiplier {
				runMult <<= 1
			}
		} else if sym < 0x101 {
			k := sym - 1
			b := mtf[k]
			buf[out] = b
			out++
			for k > 0 {
				mtf[k] = mtf[k-1]
				k--
			}
			mtf[0] = b
			counts[b]++
			runMult = 1
		} else {
			primary = out - start
			out++
			runMult = 1
		}
	}

	if primary < 0 || primary > blockLen {
		return false
	}

	var idx [257]int
	idx[0] = 1
	for i := 0; i < 256; i++ {
		idx[i+1] = idx[i] + counts[i]
	}

	transform := make([]uint32, blockLen+1)
	for k := 0; k <= blockLen; k++ {
		if k == primary {
			continue
		}
		b := buf[start+k]
		slot := idx[b]
		if slot < 0 || slot > 0x00FFFFFF {
			return false
		}
		transform[k] = (uint32(b) << 24) | uint32(slot)
		idx[b] = slot + 1
	}
	transform[primary] = 0

	var ptr uint32
	for k := blockLen - 1; k >= 0; k-- {
		slot := int(ptr & 0xFFFFFF)
		if slot < 0 || slot > blockLen {
			return false
		}
		ptr = transform[slot]
		buf[start+k] = byte(((ptr >> 24) + add) & 0xFF)
	}
	return true
}

func impBranchConvert(data []byte, width int) {
	total := len(data)
	limit := total - width
	for i := 0; i < limit; {
		b := data[i]
		i++
		if b != 0xE8 {
			continue
		}
		if width == 2 {
			if i+2 > total {
				break
			}
			v := uint32(binary.LittleEndian.Uint16(data[i : i+2]))
			res := (v - uint32(i&0xFFFF)) & 0xFFFF
			binary.LittleEndian.PutUint16(data[i:i+2], uint16(res))
			i += 2
		} else {
			if i+4 > total {
				break
			}
			v := int32(binary.LittleEndian.Uint32(data[i : i+4]))
			var res uint32
			if v < 0 && -i <= int(v) {
				res = uint32(total - int(v) - i - 1)
			} else if uint32(v) < uint32(total) {
				res = uint32(int(v) - i)
			} else {
				res = uint32(v)
			}
			binary.LittleEndian.PutUint32(data[i:i+4], res)
			i += 4
		}
	}
}

type impStream struct {
	data     []byte
	dict     []byte
	pos      int
	dictLen  int
	blockLen int
	outBase  int64
	first    bool
	eof      bool
	recs     []impDeltaRec
}

func newIMPStream(data []byte, offset int) *impStream {
	return &impStream{
		data:  data,
		pos:   offset,
		first: true,
	}
}

func (s *impStream) grow(need int) bool {
	if need < 0 || need > impMaxDict {
		return false
	}
	if len(s.dict) >= need {
		return true
	}
	next := make([]byte, need)
	copy(next, s.dict)
	s.dict = next
	return true
}

func (s *impStream) nextBlock() error {
	if s.eof {
		return errors.New("imp: unexpected EOF in solid stream")
	}
	r := newIMPBits(s.data, s.pos)
	method := int(r.get(4))
	if method > 3 {
		return fmt.Errorf("imp: unsupported block method %d", method)
	}
	last := int(r.get(1))
	unpacked := int(r.get(20))
	packed := int(r.get(20))
	if r.err {
		return errors.New("imp: truncated block header")
	}

	s.dictLen += s.blockLen
	s.outBase += int64(s.blockLen)
	s.blockLen = unpacked

	if method == 1 || method == 3 {
		if s.first {
			r.drop(5)
		} else {
			row := int(r.get(2))
			col := int(r.get(3))
			if r.err || row > 2 {
				return errors.New("imp: invalid window selector")
			}
			win := impWindows[row][col]
			impDeltaUnapply(s.recs, s.dict, s.dictLen, win)
			if win < s.dictLen {
				copy(s.dict, s.dict[s.dictLen-win:s.dictLen])
				s.dictLen = win
			}
		}
		if !s.grow(s.dictLen + unpacked + impSlack) {
			return errors.New("imp: dictionary allocation limit exceeded")
		}
		produced, ok := impLZDecode(&r, s.dict, s.dictLen, unpacked, &s.recs, true)
		if !ok {
			return errors.New("imp: LZ77 block decode failed")
		}
		if produced < unpacked {
			s.blockLen = produced
			last = 1
		}
	} else {
		if !s.grow(unpacked + impSlack) {
			return errors.New("imp: block allocation limit exceeded")
		}
		if last == 0 {
			keep := impMaxWindow - unpacked
			if keep < 0 {
				keep = 0
			} else if capRem := (len(s.dict) - impSlack) - unpacked; capRem < keep {
				keep = capRem
			}
			if keep < 0 {
				keep = 0
			}
			impDeltaUnapply(s.recs, s.dict, s.dictLen, keep)
			if keep < s.dictLen {
				copy(s.dict, s.dict[s.dictLen-keep:s.dictLen])
				s.dictLen = keep
			}
		} else {
			s.dictLen = 0
		}
		if !s.grow(s.dictLen + unpacked + impSlack) {
			return errors.New("imp: dictionary allocation limit exceeded")
		}
		s.recs = s.recs[:0]
		if method == 2 {
			if !impBWTDecode(&r, s.dict, s.dictLen, unpacked) {
				return errors.New("imp: BWT block decode failed")
			}
		} else {
			src := r.bytePos()
			if src < 0 || src > len(s.data) {
				return errors.New("imp: stored block offset out of bounds")
			}
			avail := len(s.data) - src
			if avail > unpacked {
				avail = unpacked
			}
			if avail > 0 {
				copy(s.dict[s.dictLen:s.dictLen+avail], s.data[src:src+avail])
			}
			for i := avail; i < unpacked; i++ {
				s.dict[s.dictLen+i] = 0
			}
		}
	}

	s.eof = last != 0
	s.first = false
	s.pos += packed
	if packed <= 0 && !s.eof {
		return errors.New("imp: zero-length non-final block")
	}
	return nil
}

func (s *impStream) readRange(from int64, dst []byte) error {
	if from < 0 {
		return errors.New("imp: negative stream offset")
	}
	pos := from
	got := 0
	for got < len(dst) {
		if pos < s.outBase {
			return errors.New("imp: cannot rewind solid stream")
		}
		if pos < s.outBase+int64(s.blockLen) {
			low := s.dictLen + int(pos-s.outBase)
			avail := s.blockLen - int(pos-s.outBase)
			want := len(dst) - got
			if avail > want {
				avail = want
			}
			if low < 0 || low+avail > len(s.dict) {
				return errors.New("imp: dictionary slice out of bounds")
			}
			copy(dst[got:got+avail], s.dict[low:low+avail])
			got += avail
			pos += int64(avail)
		} else {
			if err := s.nextBlock(); err != nil {
				return err
			}
		}
	}
	return nil
}

func decodeDirectory(dir []byte, records uint32) ([]byte, []int, error) {
	var plain []byte
	var chunkSizes []int
	off := 0
	for off+6 <= len(dir) && bytes.Equal(dir[off:off+6], impDirMagic[:]) {
		r := newIMPBits(dir, off+6)
		method := int(r.get(5))
		if (method & 0x0F) >= 2 {
			return nil, nil, fmt.Errorf("imp: unsupported directory chunk method %d", method&0x0F)
		}
		unpacked := int(r.get(20))
		if unpacked > 0x2000 {
			return nil, nil, fmt.Errorf("imp: directory chunk too large (%d)", unpacked)
		}
		packed := int(r.get(20))
		if r.err {
			return nil, nil, errors.New("imp: truncated directory chunk header")
		}
		if len(plain)+unpacked > impMaxDirUnpacked {
			return nil, nil, errors.New("imp: unpacked directory exceeds safety limit")
		}
		chunkBuf := make([]byte, unpacked)
		if (method & 0x0F) == 1 {
			var recs []impDeltaRec
			r.drop(5)
			if _, ok := impLZDecode(&r, chunkBuf, 0, unpacked, &recs, false); !ok {
				return nil, nil, errors.New("imp: directory LZ77 decode failed")
			}
		} else {
			src := r.bytePos()
			if src < 0 || src > len(dir) {
				return nil, nil, errors.New("imp: directory stored chunk out of bounds")
			}
			avail := len(dir) - src
			if avail > unpacked {
				avail = unpacked
			}
			copy(chunkBuf[:avail], dir[src:src+avail])
		}

		plain = append(plain, chunkBuf...)
		chunkSizes = append(chunkSizes, unpacked)
		if packed <= 0 {
			break
		}
		off += packed + 6
		if int64(len(plain)) >= int64(records)*impRecordSize && (off+6 > len(dir) || !bytes.Equal(dir[off:off+6], impDirMagic[:])) {
			break
		}
	}
	if len(chunkSizes) == 0 {
		return nil, nil, errors.New("imp: no directory chunks decoded")
	}
	return plain, chunkSizes, nil
}
