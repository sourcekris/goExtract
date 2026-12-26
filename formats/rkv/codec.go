package rkv

import (
	"fmt"
	"math"
)

// Static lookup tables shared across RKIVE literal/SEE models, initialized once
// to match RKIVE v1.92b1's exact .data tables (0x2BD88..0x360C0).
var (
	rkvLog2Tab   [5000]uint16 // 0x2D2E4: [0]=65535, [i]=round(2048*log2(i))
	rkvExp2Tab   [6656]uint16 // 0x2F9F4: min(8191, round(8192*2^(-i/512)))
	rkvLogAddTab [6500]uint16 // 0x32DF4: round(2048*log2(1+2^(-i/512)))

	rkvNumSymB1 [256]uint8 // 0x2BD88
	rkvNumSymB2 [256]uint8 // 0x2BE88 (with 0x4ABC runtime init applied)
	rkvTotB1    [512]uint8 // 0x2BF88 (with 0x4ABC runtime init applied)
	rkvTotB2    [512]uint8 // 0x2C188 (with 0x4ABC runtime init applied)
)

var (
	rkvUseHash2  = [16]bool{false, false, true, false, false, true, true}
	rkvUseExtCtx = [16]bool{false, false, false, false, false, false, true, true, false, true, true, true, true, true, true, true}
	rkvMaxOrder  = [16]int{0, 0, 0, 0, 4, 4, 4, 4, 6, 7, 8, 8, 8, 8, 8, 8}
	rkvParentOrd = [10]int{0, 0, 3, 2, 1, 4, 5, 6, 7, 2}
	rkvSEECap    = [10]int{300, 300, 250, 250, 450, 470, 500, 500, 600, 500}
	rkvSEEOrdMap = [10]int{0, 0, 1, 1, 2, 2, 3, 3, 3, 1}
	rkvRescCap   = [10]uint16{0, 0x708, 0x7D0, 0x7D0, 0xBB8, 0xFA0, 0x1388, 0x1770, 0x1F40, 0x7D0}
	rkvRescStep  = [10]uint16{0, 0x48, 0x3C, 0x3C, 0x48, 0x50, 0x5A, 0x62, 0x78, 0x3C}
)

func init() {
	rkvLog2Tab[0] = 65535
	for i := 1; i < len(rkvLog2Tab); i++ {
		rkvLog2Tab[i] = uint16(math.Floor(2048.0*math.Log2(float64(i)) + 0.5))
	}
	for i := 0; i < len(rkvExp2Tab); i++ {
		v := int(math.Floor(8192.0*math.Exp2(-float64(i)/512.0) + 0.5))
		if v > 8191 {
			v = 8191
		}
		rkvExp2Tab[i] = uint16(v)
	}
	for i := 0; i < len(rkvLogAddTab); i++ {
		rkvLogAddTab[i] = uint16(math.Floor(2048.0*math.Log2(1.0+math.Exp2(-float64(i)/512.0)) + 0.5))
	}

	fillRanges := func(dst []uint8, runs [][3]int) {
		for _, r := range runs {
			for i := r[0]; i <= r[1]; i++ {
				dst[i] = uint8(r[2])
			}
		}
	}
	fillRanges(rkvNumSymB1[:], [][3]int{
		{0, 1, 0}, {2, 2, 1}, {3, 3, 2}, {4, 4, 3}, {5, 7, 4},
		{8, 15, 5}, {16, 23, 6}, {24, 31, 7}, {32, 39, 8}, {40, 47, 9},
		{48, 71, 10}, {72, 95, 11}, {96, 127, 12}, {128, 167, 13},
		{168, 207, 14}, {208, 255, 15},
	})
	fillRanges(rkvNumSymB2[:], [][3]int{
		{0, 1, 0}, {2, 3, 1}, {4, 5, 2}, {6, 12, 3}, {13, 19, 4},
		{20, 28, 5}, {29, 37, 6}, {38, 43, 7}, {44, 49, 8}, {50, 55, 9},
		{56, 63, 10}, {64, 127, 11}, {128, 255, 12},
	})
	fillRanges(rkvTotB1[:], [][3]int{
		{0, 0, 0}, {1, 1, 1}, {2, 2, 2}, {3, 3, 3}, {4, 5, 4},
		{6, 7, 5}, {8, 15, 6}, {16, 23, 7}, {24, 31, 8}, {32, 47, 9},
		{48, 79, 10}, {80, 111, 11}, {112, 151, 12}, {152, 199, 13},
		{200, 255, 14}, {256, 511, 15},
	})
	fillRanges(rkvTotB2[:], [][3]int{
		{0, 0, 0}, {1, 1, 1}, {2, 2, 2}, {3, 3, 3}, {4, 7, 4},
		{8, 11, 5}, {12, 15, 6}, {16, 19, 7}, {20, 22, 8}, {23, 25, 9},
		{26, 28, 10}, {29, 31, 11}, {32, 34, 12}, {35, 37, 13}, {38, 40, 14},
		{41, 43, 15}, {44, 46, 16}, {47, 49, 17}, {50, 52, 18}, {53, 55, 19},
		{56, 59, 20}, {60, 63, 21}, {64, 127, 22}, {128, 255, 23},
		{256, 383, 24}, {384, 511, 25},
	})
}

// rkvBitReader implements RKIVE's LSB-first buffered bitstream (0x4914).
type rkvBitReader struct {
	data    []byte
	pos     int
	cur     byte
	mask    byte
	overrun int
}

func newRKVBitReader(data []byte) *rkvBitReader {
	br := &rkvBitReader{data: data, mask: 1}
	if len(data) > 0 {
		br.cur = data[0]
	}
	return br
}

func (b *rkvBitReader) readBit() uint32 {
	var bit uint32
	if b.cur&b.mask != 0 {
		bit = 1
	}
	b.mask <<= 1
	if b.mask == 0 {
		b.pos++
		if b.pos >= len(b.data) {
			b.overrun++
			if len(b.data) > 0 {
				b.pos = len(b.data) - 1
				b.cur = b.data[b.pos]
			} else {
				b.cur = 0
			}
		} else {
			b.cur = b.data[b.pos]
		}
		b.mask = 1
	}
	return bit
}

func (b *rkvBitReader) readBitsLSB(n int) int {
	v := 0
	for i := 0; i < n; i++ {
		if b.readBit() != 0 {
			v |= 1 << i
		}
	}
	return v
}

// rkvAC implements RKIVE's 17-bit Moffat/WNC arithmetic decoder (0x3BF8, 0x3D0C).
type rkvAC struct {
	bs   *rkvBitReader
	code uint32
	low  uint32
	high uint32
}

func newRKVAC(bs *rkvBitReader) *rkvAC {
	ac := &rkvAC{
		bs:   bs,
		low:  0,
		high: 0x1FFFF,
	}
	for i := 0; i <= 16; i++ {
		ac.code = (ac.code << 1) | bs.readBit()
	}
	return ac
}

func (a *rkvAC) renorm() {
	for {
		if a.high < 0x10000 {
			// shift out 0
		} else if a.low >= 0x10000 {
			a.code -= 0x10000
			a.low -= 0x10000
			a.high -= 0x10000
		} else if a.low >= 0x8000 && a.high < 0x18000 {
			a.code -= 0x8000
			a.low -= 0x8000
			a.high -= 0x8000
		} else {
			break
		}
		a.low <<= 1
		a.high = (a.high << 1) + 1
		a.code = (a.code << 1) + a.bs.readBit()
	}
}

func (a *rkvAC) getTarget(tot uint32) uint32 {
	rng := uint64(a.high - a.low + 1)
	num := uint64(a.code-a.low)*uint64(tot) + uint64(tot) - 1
	return uint32(num / rng)
}

func (a *rkvAC) removeSymbol(cum, freq, tot uint32) {
	if tot == 0 {
		return
	}
	rng := uint64(a.high - a.low + 1)
	newHigh := a.low + uint32(uint64(cum+freq)*rng/uint64(tot)) - 1
	newLow := a.low + uint32(uint64(cum)*rng/uint64(tot))
	if newHigh >= a.high {
		newHigh = a.high
	}
	if newHigh <= newLow {
		newLow = newHigh - 1
	}
	a.low = newLow
	a.high = newHigh
	a.renorm()
}

func (a *rkvAC) decodeBitRatio(num, den uint32) bool {
	if den == 0 {
		return false
	}
	rng := uint64(a.high - a.low + 1)
	mid := a.low + uint32(rng*uint64(num)/uint64(den))
	if mid >= a.high {
		mid = a.high - 1
	}
	if a.code >= mid {
		a.low = mid
		a.renorm()
		return true
	}
	a.high = mid - 1
	a.renorm()
	return false
}

func (a *rkvAC) decodeBitProb13(prob uint32) bool {
	rng := uint64(a.high - a.low + 1)
	mid := a.low + uint32((rng*uint64(prob))>>13)
	if mid >= a.high {
		mid = a.high - 1
	}
	if a.code >= mid {
		a.low = mid
		a.renorm()
		return true
	}
	a.high = mid - 1
	a.renorm()
	return false
}

// rkvFlagModel implements the LZ flag context model (0xC1CC, 0xC384).
type rkvFlagModel struct {
	size    int
	numSyms int
	ctx     int
	mask    int
	freqs   [512]uint16
	totals  [64]uint16
	caps    [64]uint16
}

func newRKVFlagModel(numSyms int) *rkvFlagModel {
	m := &rkvFlagModel{
		size:    512,
		numSyms: numSyms,
		mask:    511,
	}
	for i := range m.freqs {
		m.freqs[i] = 1
	}
	for i := range m.totals {
		m.totals[i] = uint16(numSyms)
		m.caps[i] = 0x190
	}
	return m
}

func (m *rkvFlagModel) decode(ac *rkvAC) int {
	grp := m.ctx >> 3
	tot := uint32(m.totals[grp])
	target := uint16(ac.getTarget(tot))
	var cum uint16
	sym := 0
	for sym < m.numSyms-1 {
		f := m.freqs[m.ctx+sym]
		if target < f {
			break
		}
		target -= f
		cum += f
		sym++
	}
	ac.removeSymbol(uint32(cum), uint32(m.freqs[m.ctx+sym]), tot)

	if m.totals[grp] > m.caps[grp] {
		m.totals[grp] = 0
		for i := 0; i < m.numSyms; i++ {
			v := (m.freqs[m.ctx+i] + 1) >> 1
			m.freqs[m.ctx+i] = v
			m.totals[grp] += v
		}
		if m.caps[grp] <= 0x257 {
			m.caps[grp] += 0x19
		}
	}
	m.freqs[m.ctx+sym] += 5
	m.totals[grp] += 5
	m.ctx = ((m.ctx + sym) << 3) & m.mask
	return sym
}

// rkvFenwickModel implements RKIVE's adaptive Fenwick-tree model (0x3EC0, 0x3F64, 0x4274).
type rkvFenwickModel struct {
	tree    []uint16
	seen    []uint16
	tot     uint16
	cap     uint16
	esc     uint16
	step    uint16
	maxCap  uint16
	size    int
	numSeen int
}

func newRKVFenwickModel(size int, cap, step, maxCap uint16) *rkvFenwickModel {
	return &rkvFenwickModel{
		tree:   make([]uint16, size),
		seen:   make([]uint16, size),
		cap:    cap,
		step:   step,
		maxCap: maxCap,
		size:   size,
	}
}

func (m *rkvFenwickModel) getFreq(idx int) uint16 {
	c := m.tree[idx]
	if idx > 0 {
		parent := idx & (idx - 1)
		for d := idx - 1; d != parent; d &= d - 1 {
			c -= m.tree[d]
		}
	}
	return c
}

func (m *rkvFenwickModel) prefixSum(idx int) uint16 {
	sum := m.tree[0]
	for idx > 0 {
		sum += m.tree[idx]
		idx &= idx - 1
	}
	return sum
}

func (m *rkvFenwickModel) add(idx int, delta uint16) {
	m.tot += delta
	if idx <= 0 {
		m.tree[0] += delta
		return
	}
	for i := idx; i < m.size; i += i & -i {
		m.tree[i] += delta
	}
}

func (m *rkvFenwickModel) rescale() {
	for i := m.size - 1; i >= 0; i-- {
		f := m.getFreq(i)
		sub := f >> 1
		if sub != 0 {
			m.add(i, uint16(-int16(sub)))
		}
	}
	if m.maxCap > m.cap {
		m.cap += m.step
	}
	m.esc = (m.esc + 1) >> 1
}

func (m *rkvFenwickModel) decode(ac *rkvAC, maxSym int) int {
	if maxSym > m.size-1 {
		maxSym = m.size - 1
	}
	if m.tot >= m.cap {
		m.rescale()
	}

	isNovel := false
	if m.esc == 0 {
		isNovel = true
	} else if m.numSeen != m.size {
		isNovel = ac.decodeBitRatio(uint32(m.tot), uint32(m.tot)+uint32(m.esc))
	}

	if !isNovel {
		var maxTot uint32
		if maxSym == m.size-1 {
			maxTot = uint32(m.tot)
		} else if maxSym <= -1 {
			maxTot = 0
		} else {
			maxTot = uint32(m.prefixSum(maxSym))
		}
		if maxTot == 0 {
			return 0
		}
		target := uint16(ac.getTarget(maxTot))
		var sym int
		var cum uint16
		if target < m.tree[0] {
			sym = 0
			cum = 0
		} else {
			rem := target - m.tree[0]
			pos := 0
			for step := m.size >> 1; step != 0; step >>= 1 {
				cand := pos + step
				v := m.tree[cand]
				if rem >= v {
					pos = cand
					rem -= v
				}
			}
			cum = target - rem
			sym = pos + 1
		}
		freq := m.getFreq(sym)
		ac.removeSymbol(uint32(cum), uint32(freq), maxTot)
		m.add(sym, 1)
		return sym
	}

	// Novel symbol (0x4474..0x456E).
	m.esc++
	var unseen uint32
	if maxSym == m.size-1 {
		unseen = uint32(m.size - m.numSeen)
	} else {
		unseen = 1
		for i := 0; i < maxSym; i++ {
			if m.seen[i] == 0 {
				unseen++
			}
		}
	}
	if unseen == 0 {
		return 0
	}
	target := ac.getTarget(unseen)
	var cnt uint32
	sym := 0
	if target > 0 {
		for sym < m.size {
			if m.seen[sym] == 0 {
				cnt++
			}
			sym++
			if cnt >= target {
				break
			}
		}
	}
	for sym < m.size && m.seen[sym] != 0 {
		sym++
	}
	if sym >= m.size {
		sym = m.size - 1
	}
	ac.removeSymbol(cnt, 1, unseen)
	m.seen[sym]++
	m.numSeen++
	m.add(sym, 1)
	return sym
}

// =========================================================================
// Fast Literal Coder for modes -mf1..-mf3 (paramA <= 3, 0x18144 / 0x18CA8)
// =========================================================================

type rkvFastCtx struct {
	tree    [256]uint16
	seen    [256]uint8
	tot     uint16
	esc     uint16
	single  uint16
	cap     uint16
	step    uint16
	numSeen int
}

type rkvFastLitModel struct {
	ctxs     [2048]rkvFastCtx
	o0Freq   [256]uint16
	o0Seen   [256]uint8
	o0Tot    uint16
	o0Esc    uint16
	o0Single uint16
	o0Cap    uint16
	o0Num    int
}

func newRKVFastLitModel() *rkvFastLitModel {
	m := &rkvFastLitModel{}
	m.reset()
	return m
}

func (m *rkvFastLitModel) reset() {
	for i := range m.ctxs {
		m.ctxs[i] = rkvFastCtx{cap: 0x64, step: 0x52}
	}
	m.o0Freq = [256]uint16{}
	m.o0Seen = [256]uint8{}
	m.o0Tot = 0
	m.o0Esc = 0
	m.o0Single = 0
	m.o0Cap = 0x258
	m.o0Num = 0
}

func (c *rkvFastCtx) getFreq(idx int) uint16 {
	v := c.tree[idx]
	if idx > 0 {
		parent := idx & (idx - 1)
		for d := idx - 1; d != parent; d &= d - 1 {
			v -= c.tree[d]
		}
	}
	return v
}

func (c *rkvFastCtx) add(idx int, delta uint16) {
	c.tot += delta
	if idx <= 0 {
		c.tree[0] += delta
		return
	}
	for i := idx; i <= 0xFF; i += i & -i {
		c.tree[i] += delta
	}
}

func (c *rkvFastCtx) rescale() {
	for i := 0xFF; i >= 0; i-- {
		f := c.getFreq(i)
		sub := f >> 1
		if sub != 0 {
			c.add(i, uint16(-int16(sub)))
		}
	}
	c.esc = (c.esc + 1) >> 1
	if c.cap <= 0x63F {
		c.cap += c.step
	}
	if c.step > 0x37 {
		c.step -= 3
	}
}

func (m *rkvFastLitModel) rescaleO0() {
	m.o0Tot = 0
	m.o0Esc = (m.o0Esc + 1) >> 1
	for i := 0; i < 256; i++ {
		v := (m.o0Freq[i] + 1) >> 1
		m.o0Freq[i] = v
		m.o0Tot += v
	}
	if m.o0Cap <= 0x4AF {
		m.o0Cap += 0x14
	}
}

func (m *rkvFastLitModel) decode(ac *rkvAC, buf []byte, pos int) byte {
	ctxIdx := ((int(buf[pos-3]) << 4) & 0x400) | ((int(buf[pos-2]) << 2) & 0x300) | int(buf[pos-1])
	c := &m.ctxs[ctxIdx]

	if c.tot >= c.cap {
		c.rescale()
	}

	escO1 := false
	if c.numSeen <= 0xFF {
		if c.esc == 0 {
			escO1 = true
		} else if c.single != 0 && c.single < c.tot {
			escO1 = ac.decodeBitRatio(uint32(c.tot-c.single), uint32(c.tot))
		} else {
			escO1 = ac.decodeBitRatio(uint32(c.tot), uint32(c.tot)+uint32(c.esc))
		}
		if escO1 {
			c.esc++
		}
	}

	if !escO1 {
		if c.tot == 0 {
			return 0
		}
		target := uint16(ac.getTarget(uint32(c.tot)))
		var sym int
		var cum uint16
		if target < c.tree[0] {
			sym = 0
			cum = 0
		} else {
			rem := target - c.tree[0]
			p := 0
			for step := 0x80; step != 0; step >>= 1 {
				cand := p + step
				v := c.tree[cand]
				if rem >= v {
					p = cand
					rem -= v
				}
			}
			cum = target - rem
			sym = p + 1
		}
		freq := c.getFreq(sym)
		ac.removeSymbol(uint32(cum), uint32(freq), uint32(c.tot))
		if c.numSeen <= 0xFF && c.seen[sym] == 1 {
			c.single--
			c.seen[sym]++
		}
		c.add(sym, 1)
		return byte(sym)
	}

	// Order-0 fallback (0x18F50).
	if m.o0Tot >= m.o0Cap {
		m.rescaleO0()
	}

	escO0 := false
	if m.o0Num <= 0xFF {
		if m.o0Esc == 0 {
			escO0 = true
		} else if m.o0Single != 0 && m.o0Single < m.o0Tot {
			escO0 = ac.decodeBitRatio(uint32(m.o0Tot-m.o0Single), uint32(m.o0Tot))
		} else {
			escO0 = ac.decodeBitRatio(2*uint32(m.o0Tot)-uint32(m.o0Esc), 2*uint32(m.o0Tot))
		}
	}

	var sym int
	if !escO0 {
		sumTot := uint32(m.o0Tot)
		for i := 0; i < 256; i++ {
			if c.seen[i] != 0 {
				sumTot -= uint32(m.o0Freq[i])
			}
		}
		if sumTot == 0 {
			return 0
		}
		target := ac.getTarget(sumTot)
		var cum uint32
		sym = 0
		for steps := 0; steps < 256; steps++ {
			if c.seen[sym] == 0 {
				next := cum + uint32(m.o0Freq[sym])
				if next > target {
					break
				}
				cum = next
			}
			sym = (sym + 1) & 0xFF
		}
		for steps := 0; steps < 256 && c.seen[sym] != 0; steps++ {
			sym = (sym + 1) & 0xFF
		}
		ac.removeSymbol(cum, uint32(m.o0Freq[sym]), sumTot)
	} else {
		m.o0Esc++
		if m.o0Num >= 256 {
			return 0
		}
		unseen := uint32(256 - m.o0Num)
		target := ac.getTarget(unseen)
		var cum uint32
		sym = 0
		for steps := 0; steps < 256 && cum < target; steps++ {
			if m.o0Seen[sym] == 0 {
				cum++
			}
			sym = (sym + 1) & 0xFF
		}
		for steps := 0; steps < 256 && m.o0Seen[sym] != 0; steps++ {
			sym = (sym + 1) & 0xFF
		}
		ac.removeSymbol(cum, 1, unseen)
		m.o0Seen[sym]++
		m.o0Num++
	}

	// Update order-0 and order-1 (0x19135 / 0x19281).
	if m.o0Freq[sym] == 0 {
		m.o0Single++
	} else if m.o0Freq[sym] == 1 {
		m.o0Single--
	}
	m.o0Freq[sym]++
	m.o0Tot++

	c.single++
	c.seen[sym]++
	c.numSeen++
	if c.numSeen <= 0xFF && c.seen[sym] == 1 {
		c.single--
		c.seen[sym]++
	}
	c.add(sym, 1)
	return byte(sym)
}

// =========================================================================
// PPM / SEE Literal Coder for modes -mb1..-mb3 & -mt1..-mt3 (paramA > 3)
// =========================================================================

type rkvSEEEntry struct {
	noEsc uint16
	esc   uint16
	bias  int32
}

type rkvSEEEntrySmall struct {
	noEsc uint16
	esc   uint16
}

type rkvSEE struct {
	mode int
	cap  int

	tab0 []rkvSEEEntrySmall // 0x161DE: only for mode > 5 (size 0x14000)
	tab1 []rkvSEEEntry      // 0x161C8: only for mode > 5 (size 0x14000)
	tab2 []rkvSEEEntry      // 0x161A6: always (size 0xA00 = 2560)

	last0 *rkvSEEEntrySmall
	last1 *rkvSEEEntry
	last2 *rkvSEEEntry

	logP0NoEsc, logP0Esc int32
	logM0NoEsc, logM0Esc int32
	logP1NoEsc, logP1Esc int32
	logM1NoEsc, logM1Esc int32
	logP2NoEsc, logP2Esc int32
}

func newRKVSEE(mode int) *rkvSEE {
	s := &rkvSEE{
		mode: mode,
		cap:  500,
		tab2: make([]rkvSEEEntry, 0xA00),
	}
	if mode > 5 {
		s.tab0 = make([]rkvSEEEntrySmall, 0x14000)
		s.tab1 = make([]rkvSEEEntry, 0x14000)
	}

	// Replicate 0x161F1..0x16398 exact initialization loop.
	initBias := int32(-0x4CC) // 0xFFFFFB34
	for numSym := 0; numSym <= 0xFF; numSym++ {
		for tot := numSym; tot < numSym+0x200; tot++ {
			b1Num := int(rkvNumSymB1[numSym])
			t := tot
			if t > 0x1FF {
				t = 0x1FF
			}
			b1Tot := int(rkvTotB1[t])
			idx := (b1Tot << 4) + b1Num
			if s.tab2[idx].noEsc == 0 {
				noEscVal := uint16(2*tot - numSym)
				escVal := uint16(numSym)
				for ord := 0; ord <= 9; ord++ {
					s.tab2[ord*0x100+idx] = rkvSEEEntry{
						noEsc: noEscVal,
						esc:   escVal,
						bias:  initBias,
					}
					if mode > 5 {
						base := ord * 0x2000
						for b := 0; b < 32; b++ {
							s.tab1[base+b*0x100+idx] = rkvSEEEntry{
								noEsc: noEscVal,
								esc:   escVal,
								bias:  -0x266, // 0xFFFFFD9A
							}
						}
						if ord <= 4 {
							// C integer div by 2 toward zero.
							hNoEsc := uint16(int32(int(2*tot-numSym)) / 2)
							hEsc := uint16(int32(numSym) / 2)
							for b := 0; b < 32; b++ {
								s.tab0[base+b*0x100+idx] = rkvSEEEntrySmall{
									noEsc: hNoEsc,
									esc:   hEsc,
								}
							}
						}
					}
				}
			}
		}
		initBias += 2
	}
	return s
}

func rkvLog2(v int) int32 {
	if v > 4999 {
		v = 4999
	}
	if v < 0 {
		v = 0
	}
	return int32(rkvLog2Tab[v])
}

func rkvLogAddDiff(d int32) int32 {
	// C signed division by 4 toward zero: d / 4.
	idx := d / 4
	if idx > 0x1963 || idx < 0 {
		return 0
	}
	return int32(rkvLogAddTab[idx])
}

func rkvLogSum(a, b int32) int32 {
	if a >= b {
		return a + rkvLogAddDiff(a-b)
	}
	return b + rkvLogAddDiff(b-a)
}

func rkvLogOddsToNoEsc(diff int32) int32 {
	if diff >= 0 {
		return -rkvLogAddDiff(diff)
	}
	return diff - rkvLogAddDiff(-diff)
}

func rkvLogOddsToEsc(diff int32) int32 {
	if diff >= 0 {
		return -(diff + rkvLogAddDiff(diff))
	}
	return -rkvLogAddDiff(-diff)
}

func (s *rkvSEE) estimate(tot, numSym, ctxFlags, order, b1Num, b1Tot, b2Num, b2Tot int) int32 {
	s.cap = rkvSEECap[order]
	if numSym > 3 {
		order = rkvSEEOrdMap[order]
	}

	if s.mode > 5 {
		// Table 0 (0x165C1..0x16718)
		idx0 := (order << 13) | (ctxFlags & 0x1F00) | (b1Tot << 4) | b1Num
		e0 := &s.tab0[idx0]
		s.last0 = e0
		if int(e0.noEsc) > b2Tot && int(e0.esc) > b2Num {
			logSum := rkvLog2(int(e0.noEsc) + int(e0.esc))
			s.logP0NoEsc = rkvLog2(int(e0.noEsc)) - logSum
			s.logP0Esc = rkvLog2(int(e0.esc)) - logSum
		} else {
			logDen := rkvLog2(2 * tot)
			s.logP0NoEsc = rkvLog2(2*tot-numSym) - logDen
			s.logP0Esc = rkvLog2(numSym) - logDen
		}
		diff0 := s.logP0NoEsc - s.logP0Esc
		s.logM0NoEsc = rkvLogOddsToNoEsc(diff0)
		s.logM0Esc = rkvLogOddsToEsc(diff0)

		// Table 1 (0x16719..0x16940)
		idx1 := (order << 13) | ((ctxFlags & 0x1F) << 8) | (b1Tot << 4) | b1Num
		e1 := &s.tab1[idx1]
		s.last1 = e1
		if int(e1.noEsc) > b2Tot && int(e1.esc) > b2Num {
			logSum := rkvLog2(int(e1.noEsc) + int(e1.esc))
			s.logP1NoEsc = rkvLog2(int(e1.noEsc)) - logSum
			s.logP1Esc = rkvLog2(int(e1.esc)) - logSum
		} else {
			logDen := rkvLog2(2 * tot)
			s.logP1NoEsc = rkvLog2(2*tot-numSym) - logDen
			s.logP1Esc = rkvLog2(numSym) - logDen
		}
		bNoEsc := rkvLogSum(e1.bias+s.logP1NoEsc, s.logM0NoEsc)
		bEsc := rkvLogSum(e1.bias+s.logP1Esc, s.logM0Esc)
		diff1 := bNoEsc - bEsc
		s.logM1NoEsc = rkvLogOddsToNoEsc(diff1)
		s.logM1Esc = rkvLogOddsToEsc(diff1)
	}

	// Table 2 (0x16941..0x16B30)
	idx2 := (order << 8) | (b1Tot << 4) | b1Num
	e2 := &s.tab2[idx2]
	s.last2 = e2
	if int(e2.noEsc) > b2Tot && int(e2.esc) > b2Num {
		logSum := rkvLog2(int(e2.noEsc) + int(e2.esc))
		s.logP2NoEsc = rkvLog2(int(e2.noEsc)) - logSum
		s.logP2Esc = rkvLog2(int(e2.esc)) - logSum
	} else {
		logDen := rkvLog2(2 * tot)
		s.logP2NoEsc = rkvLog2(2*tot-numSym) - logDen
		s.logP2Esc = rkvLog2(numSym) - logDen
	}

	if s.mode <= 5 {
		return s.logP2NoEsc
	}
	bNoEsc := rkvLogSum(e2.bias+s.logP2NoEsc, s.logM1NoEsc)
	bEsc := rkvLogSum(e2.bias+s.logP2Esc, s.logM1Esc)
	return rkvLogOddsToNoEsc(bNoEsc - bEsc)
}

func (s *rkvSEE) update(esc bool) {
	if s.mode > 5 {
		e0 := s.last0
		if int(e0.noEsc)+int(e0.esc) >= s.cap {
			e0.noEsc >>= 1
			e0.esc >>= 1
		}
		if esc {
			e0.esc += 3
		} else {
			e0.noEsc += 3
		}

		e1 := s.last1
		if int(e1.noEsc)+int(e1.esc) >= s.cap {
			e1.noEsc = (e1.noEsc + 1) >> 1
			e1.esc = (e1.esc + 1) >> 1
		}
		if esc {
			e1.bias += s.logP1Esc - s.logM0Esc
			e1.esc += 3
		} else {
			e1.bias += s.logP1NoEsc - s.logM0NoEsc
			e1.noEsc += 3
		}
		if e1.bias > 0x14000 {
			e1.bias = 0x14000
		}
		if e1.bias < -0x14000 {
			e1.bias = -0x14000
		}

		e2 := s.last2
		if int(e2.noEsc)+int(e2.esc) >= s.cap {
			e2.noEsc = (e2.noEsc + 1) >> 1
			e2.esc = (e2.esc + 1) >> 1
		}
		if esc {
			e2.bias += s.logP2Esc - s.logM1Esc
			e2.esc += 3
		} else {
			e2.bias += s.logP2NoEsc - s.logM1NoEsc
			e2.noEsc += 3
		}
		if e2.bias > 0x14000 {
			e2.bias = 0x14000
		}
		if e2.bias < -0x14000 {
			e2.bias = -0x14000
		}
		return
	}

	e2 := s.last2
	if int(e2.noEsc)+int(e2.esc) >= s.cap {
		e2.noEsc = (e2.noEsc + 1) >> 1
		e2.esc = (e2.esc + 1) >> 1
	}
	if esc {
		e2.esc += 3
	} else {
		e2.noEsc += 3
	}
}

type rkvSymNode struct {
	next *rkvSymNode
	freq uint16
	sym  byte
}

type rkvCtxNode struct {
	head       *rkvSymNode // +0x00
	tail       *rkvSymNode // +0x04
	child      *rkvCtxNode // +0x08 (also used as key0 for hash8!)
	next       *rkvCtxNode // +0x0C (sibling or free-list; for LRU root nodes, prev/next are stored in lruPrev/lruNext!)
	lruPrev    uint16      // +0x0C when root node
	lruNext    uint16      // +0x0E when root node
	tot        uint16      // +0x10
	numSym     uint8       // +0x12
	limitShift uint8       // +0x13 (rescale threshold = int(limitShift) << 4)
	ch         byte        // +0x14
	key0       uint32      // hash8 +0x08
	key1       uint32      // hash8 +0x14
}

type rkvPredEntry struct {
	hit  uint8
	miss uint8
	sym  byte
}

type rkvPPMModel struct {
	mode     int
	textHint bool

	// Order-0
	o0Cap    uint16
	o0NumSym uint16
	o0Tot    uint16
	o0MaxF   uint16
	o0Freq   [256]uint16

	// SEE
	see *rkvSEE

	// Adaptive binary tables for single-symbol predictors
	adaptMissA [256]uint16 // +0x20C
	adaptHitA  [256]uint16 // +0x40C
	adaptMissB [256]uint16 // +0x60C
	adaptHitB  [256]uint16 // +0x80C

	// Order-1 static array (512 entries)
	o1Nodes   [512]rkvCtxNode
	o1LRUHead uint16
	o1LRUTail uint16

	// Order-2 trie roots (65536 entries)
	tab2      []*rkvCtxNode
	t2LRUHead uint16
	t2LRUTail uint16
	t2Count   int

	// Extended 2-byte context tables (only when rkvUseExtCtx[mode])
	tabA, tabB, tabC                   []*rkvCtxNode
	tALRUHead, tALRUTail               uint16
	tBLRUHead, tBLRUTail               uint16
	tCLRUHead, tCLRUTail               uint16
	tACount, tBCount, tCCount          int

	// Hash-8 table (only when maxOrder == 8)
	tab8      []*rkvCtxNode
	t8Next    []uint16
	t8Prev    []uint16
	t8LRUHead uint16
	t8LRUTail uint16
	t8Count   int

	// 3-byte direct predictor caches (when !rkvUseExtCtx[mode])
	predCache2 []rkvPredEntry // 65536
	predCache3 []rkvPredEntry // 65536

	// Order-1..3 secondary 3-byte predictor caches (when mode > 4)
	predS1 [256]rkvPredEntry
	predS2 [256]rkvPredEntry
	predS3 [256]rkvPredEntry

	// Exclusion table
	exclGen byte
	excl    [256]byte

	// Memory pool limits & free lists (to match RKIVE's exact LRU eviction!)
	maxSymNodes   int
	maxCtxNodes   int
	maxHash8Nodes int
	allocSym      int
	allocCtx      int
	allocHash8    int
	freeSym       *rkvSymNode
	freeCtx       *rkvCtxNode
	freeHash8     *rkvCtxNode

	// Per-byte scratch context state
	hist      [8]byte // b[-1]..b[-8]
	histW0    uint32  // LE uint32(buf[pos-4:pos])
	histW1    uint32  // LE uint32(buf[pos-8:pos-4])
	useExcl   bool
	ac        *rkvAC
	ctxs      [11]*rkvCtxNode
	predPtr2  *rkvPredEntry
	predPtr3  *rkvPredEntry
	predPtrS1 *rkvPredEntry
	predPtrS2 *rkvPredEntry
	predPtrS3 *rkvPredEntry
	tried     [11]bool
	hasSym    [11]bool
}

func newRKVPPMModel(mode int) *rkvPPMModel {
	m := &rkvPPMModel{
		mode: mode,
		tab2: make([]*rkvCtxNode, 65536),
	}
	if rkvUseExtCtx[mode] {
		m.tabA = make([]*rkvCtxNode, 65536)
		m.tabB = make([]*rkvCtxNode, 65536)
		m.tabC = make([]*rkvCtxNode, 65536)
	} else {
		m.predCache2 = make([]rkvPredEntry, 65536)
		m.predCache3 = make([]rkvPredEntry, 65536)
	}
	if rkvMaxOrder[mode] > 7 {
		m.tab8 = make([]*rkvCtxNode, 65536)
		m.t8Next = make([]uint16, 65536)
		m.t8Prev = make([]uint16, 65536)
	}
	switch mode {
	case 4:
		m.maxCtxNodes = 0x4923
		m.maxSymNodes = 0x24900
	case 5:
		m.maxCtxNodes = 0x6184
		m.maxSymNodes = 0x32460
	case 6:
		// RKIVE 1.92b1 falls through 0x4CB8 -> 0x4CCC (missing break in switch).
		m.maxCtxNodes = 0x30D40
		m.maxSymNodes = 0x125070
	case 8:
		m.maxCtxNodes = 0x16DAF
		m.maxSymNodes = 0x691E0
	case 9, 12:
		m.maxCtxNodes = 0x3F7A0
		m.maxSymNodes = 0x16E360
	case 10, 13, 14:
		m.maxCtxNodes = 0x32E33
		m.maxHash8Nodes = 0x7A181
		m.maxSymNodes = 0x1CF660
	default:
		m.maxCtxNodes = 0x30D40
		m.maxSymNodes = 0x125070
	}
	m.see = newRKVSEE(mode)
	m.reset()
	return m
}

func (m *rkvPPMModel) reset() {
	m.o0Cap = 0x258
	m.o0NumSym = 0
	m.o0Tot = 0
	m.o0MaxF = 0
	m.o0Freq = [256]uint16{}

	m.adaptMissA = [256]uint16{}
	m.adaptHitA = [256]uint16{}
	m.adaptMissB = [256]uint16{}
	m.adaptHitB = [256]uint16{}

	for i := range m.o1Nodes {
		m.o1Nodes[i] = rkvCtxNode{
			lruPrev:    uint16(i),
			lruNext:    uint16(i),
			limitShift: 6,
		}
	}
	m.o1LRUHead = 0
	m.o1LRUTail = 0

	clear(m.tab2)
	m.t2LRUHead, m.t2LRUTail, m.t2Count = 0, 0, 0
	if rkvUseExtCtx[m.mode] {
		clear(m.tabA)
		clear(m.tabB)
		clear(m.tabC)
		m.tALRUHead, m.tALRUTail, m.tACount = 0, 0, 0
		m.tBLRUHead, m.tBLRUTail, m.tBCount = 0, 0, 0
		m.tCLRUHead, m.tCLRUTail, m.tCCount = 0, 0, 0
	} else {
		clear(m.predCache2)
		clear(m.predCache3)
	}
	if m.tab8 != nil {
		clear(m.tab8)
		m.t8LRUHead, m.t8LRUTail, m.t8Count = 0, 0, 0
	}
	m.predS1 = [256]rkvPredEntry{}
	m.predS2 = [256]rkvPredEntry{}
	m.predS3 = [256]rkvPredEntry{}

	m.exclGen = 0
	m.excl = [256]byte{}

	// Reset pools (allocating initial chunk of each just like 0x4E83..0x4FC5).
	m.allocSym = 0
	m.allocCtx = 0
	m.allocHash8 = 0
	m.freeSym = nil
	m.freeCtx = nil
	m.freeHash8 = nil
	m.growSymPool()
	m.growCtxPool()
	if m.tab8 != nil {
		m.growHash8Pool()
	}
}

func (m *rkvPPMModel) growSymPool() {
	chunk := make([]rkvSymNode, 0x4920)
	for i := range chunk {
		chunk[i].next = m.freeSym
		m.freeSym = &chunk[i]
	}
	m.allocSym += 0x4920
}

func (m *rkvPPMModel) growCtxPool() {
	chunk := make([]rkvCtxNode, 0x1861)
	for i := range chunk {
		chunk[i].next = m.freeCtx
		m.freeCtx = &chunk[i]
	}
	m.allocCtx += 0x1861
}

func (m *rkvPPMModel) growHash8Pool() {
	chunk := make([]rkvCtxNode, 0x1861)
	for i := range chunk {
		chunk[i].next = m.freeHash8
		m.freeHash8 = &chunk[i]
	}
	m.allocHash8 += 0x1861
}

func (m *rkvPPMModel) freeSubtree(n *rkvCtxNode) {
	if n.head != nil {
		n.tail.next = m.freeSym
		m.freeSym = n.head
	}
	for c := n.child; c != nil; {
		next := c.next
		m.freeSubtree(c)
		c = next
	}
	n.next = m.freeCtx
	m.freeCtx = n
}

func (m *rkvPPMModel) evictTab2() {
	if m.t2LRUHead == m.t2LRUTail {
		return
	}
	idx := m.t2LRUTail
	n := m.tab2[idx]
	m.tab2[idx] = nil
	nxt := n.lruNext
	m.t2LRUTail = nxt
	m.tab2[nxt].lruPrev = nxt
	m.freeSubtree(n)
	m.t2Count--
}

func (m *rkvPPMModel) evictExtTab() {
	if m.tCCount > m.tBCount && m.tCCount > m.tACount {
		if m.tCLRUHead == m.tCLRUTail {
			return
		}
		idx := m.tCLRUTail
		n := m.tabC[idx]
		m.tabC[idx] = nil
		nxt := n.lruNext
		m.tCLRUTail = nxt
		m.tabC[nxt].lruPrev = nxt
		m.freeSubtree(n)
		m.tCCount--
	} else if m.tACount > m.tBCount {
		if m.tALRUHead == m.tALRUTail {
			return
		}
		idx := m.tALRUTail
		n := m.tabA[idx]
		m.tabA[idx] = nil
		nxt := n.lruNext
		m.tALRUTail = nxt
		m.tabA[nxt].lruPrev = nxt
		m.freeSubtree(n)
		m.tACount--
	} else {
		if m.tBLRUHead == m.tBLRUTail {
			return
		}
		idx := m.tBLRUTail
		n := m.tabB[idx]
		m.tabB[idx] = nil
		nxt := n.lruNext
		m.tBLRUTail = nxt
		m.tabB[nxt].lruPrev = nxt
		m.freeSubtree(n)
		m.tBCount--
	}
}

func (m *rkvPPMModel) evictTab8() {
	if m.tab8 == nil || m.t8LRUHead == m.t8LRUTail {
		return
	}
	idx := m.t8LRUTail
	c := m.tab8[idx]
	m.tab8[idx] = nil
	nxt := m.t8Next[idx]
	m.t8LRUTail = nxt
	m.t8Prev[nxt] = nxt
	for c != nil {
		if c.head != nil {
			c.tail.next = m.freeSym
			m.freeSym = c.head
		}
		next := c.next
		c.next = m.freeHash8
		m.freeHash8 = c
		m.t8Count--
		c = next
	}
}

func (m *rkvPPMModel) allocSymNode() *rkvSymNode {
	if m.freeSym == nil && m.allocSym < m.maxSymNodes {
		m.growSymPool()
	}
	if m.freeSym == nil {
		maxExt := m.tACount
		if m.tBCount > maxExt {
			maxExt = m.tBCount
		}
		if m.tCCount > maxExt {
			maxExt = m.tCCount
		}
		if m.t8Count > m.t2Count*80 {
			m.evictTab8()
		} else if m.t2Count > maxExt*3 && m.t2Count > 5 {
			m.evictTab2()
		} else if maxExt > 5 {
			m.evictExtTab()
		}
		for m.freeSym == nil {
			maxExt = m.tACount
			if m.tBCount > maxExt {
				maxExt = m.tBCount
			}
			if m.tCCount > maxExt {
				maxExt = m.tCCount
			}
			if m.t8Count > m.t2Count*80 {
				m.evictTab8()
			} else if m.t2Count > maxExt*3 {
				m.evictTab2()
			} else if maxExt > 0 {
				m.evictExtTab()
			} else {
				// Fallback safety: grow pool to prevent infinite loop on malformed data.
				m.growSymPool()
			}
		}
	}
	n := m.freeSym
	m.freeSym = n.next
	n.next = nil
	return n
}

func (m *rkvPPMModel) allocCtxNode(next *rkvCtxNode, initLimit int, ch byte) *rkvCtxNode {
	if m.freeCtx == nil && m.allocCtx < m.maxCtxNodes {
		m.growCtxPool()
	}
	if m.freeCtx == nil {
		maxExt := m.tACount
		if m.tBCount > maxExt {
			maxExt = m.tBCount
		}
		if m.tCCount > maxExt {
			maxExt = m.tCCount
		}
		if m.t2Count > maxExt*3 {
			m.evictTab2()
		} else {
			m.evictExtTab()
		}
		if m.freeCtx == nil {
			m.growCtxPool()
		}
	}
	n := m.freeCtx
	m.freeCtx = n.next
	*n = rkvCtxNode{
		next:       next,
		limitShift: uint8(initLimit >> 4),
		ch:         ch,
	}
	return n
}

func (m *rkvPPMModel) allocHash8Node(next *rkvCtxNode) *rkvCtxNode {
	if m.freeHash8 == nil && m.allocHash8 < m.maxHash8Nodes {
		m.growHash8Pool()
	}
	if m.freeHash8 == nil {
		m.evictTab8()
		if m.freeHash8 == nil {
			m.growHash8Pool()
		}
	}
	n := m.freeHash8
	m.freeHash8 = n.next
	*n = rkvCtxNode{
		next:       next,
		limitShift: 0x0C,
		key0:       m.histW0,
		key1:       m.histW1,
	}
	m.t8Count++
	return n
}

// touchLRU updates a 65536-entry pointer table's LRU list when accessing an existing entry.
func touchLRU(tab []*rkvCtxNode, head, tail *uint16, idx uint16, n *rkvCtxNode) {
	if *head == idx {
		return
	}
	if *tail == idx {
		nxt := n.lruNext
		*tail = nxt
		tab[nxt].lruPrev = nxt
	} else {
		tab[n.lruPrev].lruNext = n.lruNext
		tab[n.lruNext].lruPrev = n.lruPrev
	}
	tab[*head].lruNext = idx
	n.lruPrev = *head
	n.lruNext = idx
	*head = idx
}

func insertLRU(tab []*rkvCtxNode, head, tail *uint16, idx uint16, n *rkvCtxNode) {
	n.lruNext = idx
	if h := tab[*head]; h != nil {
		h.lruNext = idx
		n.lruPrev = *head
		*head = idx
	} else {
		*head = idx
		*tail = idx
		n.lruPrev = idx
	}
}

func findChildMTF(parent *rkvCtxNode, ch byte) *rkvCtxNode {
	c := parent.child
	if c == nil {
		return nil
	}
	if c.ch == ch {
		return c
	}
	for prev := c; prev.next != nil; prev = prev.next {
		if prev.next.ch == ch {
			found := prev.next
			prev.next = found.next
			found.next = parent.child
			parent.child = found
			return found
		}
	}
	return nil
}

// lookupContexts replicates 0x62CC(this, create=true).
func (m *rkvPPMModel) lookupContexts() {
	m.ctxs = [11]*rkvCtxNode{}
	m.tried = [11]bool{}
	m.hasSym = [11]bool{}

	maxOrd := rkvMaxOrder[m.mode]

	// Order-2 trie root (ctx[4]) + children ctx[5], ctx[6], ctx[7].
	idx2 := uint16(m.hist[0]) | (uint16(m.hist[1]) << 8)
	n4 := m.tab2[idx2]
	if n4 != nil {
		touchLRU(m.tab2, &m.t2LRUHead, &m.t2LRUTail, idx2, n4)
		m.ctxs[4] = n4
		if n4.numSym != 0 {
			m.hasSym[4] = true
		}
		if maxOrd > 4 {
			n5 := findChildMTF(n4, m.hist[2])
			if n5 != nil {
				m.ctxs[5] = n5
				if n5.numSym != 0 {
					m.hasSym[5] = true
				}
				n6 := findChildMTF(n5, m.hist[3])
				if n6 != nil {
					m.ctxs[6] = n6
					if n6.numSym != 0 {
						m.hasSym[6] = true
					}
					if maxOrd > 6 {
						n7 := findChildMTF(n6, m.hist[4])
						if n7 != nil {
							m.ctxs[7] = n7
							if n7.numSym != 0 {
								m.hasSym[7] = true
							}
						} else {
							n7 = m.allocCtxNode(n6.child, 0x96, m.hist[4])
							n6.child = n7
							m.ctxs[7] = n7
						}
					}
				} else {
					n6 = m.allocCtxNode(n5.child, 0x96, m.hist[3])
					n5.child = n6
					m.ctxs[6] = n6
					if maxOrd > 6 {
						n7 := m.allocCtxNode(n6.child, 0x96, m.hist[4])
						n6.child = n7
						m.ctxs[7] = n7
					}
				}
			} else {
				n5 = m.allocCtxNode(n4.child, 0x78, m.hist[2])
				n4.child = n5
				m.ctxs[5] = n5
				n6 := m.allocCtxNode(n5.child, 0x96, m.hist[3])
				n5.child = n6
				m.ctxs[6] = n6
				if maxOrd > 6 {
					n7 := m.allocCtxNode(n6.child, 0x96, m.hist[4])
					n6.child = n7
					m.ctxs[7] = n7
				}
			}
		}
	} else {
		n4 = m.allocCtxNode(nil, 0x8C, 0)
		m.tab2[idx2] = n4
		m.ctxs[4] = n4
		insertLRU(m.tab2, &m.t2LRUHead, &m.t2LRUTail, idx2, n4)
		m.t2Count++
		if maxOrd > 4 {
			n5 := m.allocCtxNode(n4.child, 0x78, m.hist[2])
			n4.child = n5
			m.ctxs[5] = n5
			n6 := m.allocCtxNode(n5.child, 0x96, m.hist[3])
			n5.child = n6
			m.ctxs[6] = n6
			if maxOrd > 6 {
				n7 := m.allocCtxNode(n6.child, 0x96, m.hist[4])
				n6.child = n7
				m.ctxs[7] = n7
			}
		}
	}

	// Extended 2-byte contexts (ctx[2], ctx[3], ctx[9]) OR 3-byte predictor caches.
	if rkvUseExtCtx[m.mode] {
		// tabA -> ctx[2], indexed by b[-3] | (b[-4]<<8)
		idxA := uint16(m.hist[2]) | (uint16(m.hist[3]) << 8)
		if n := m.tabA[idxA]; n != nil {
			touchLRU(m.tabA, &m.tALRUHead, &m.tALRUTail, idxA, n)
			m.ctxs[2] = n
			if n.numSym != 0 {
				m.hasSym[2] = true
			}
		} else {
			n = m.allocCtxNode(nil, 0x50, 0)
			m.tabA[idxA] = n
			m.ctxs[2] = n
			insertLRU(m.tabA, &m.tALRUHead, &m.tALRUTail, idxA, n)
			m.tACount++
		}
		// tabB -> ctx[3], indexed by b[-4] | (b[-8]<<8)
		idxB := uint16(m.hist[3]) | (uint16(m.hist[7]) << 8)
		if n := m.tabB[idxB]; n != nil {
			touchLRU(m.tabB, &m.tBLRUHead, &m.tBLRUTail, idxB, n)
			m.ctxs[3] = n
			if n.numSym != 0 {
				m.hasSym[3] = true
			}
		} else {
			n = m.allocCtxNode(nil, 0x50, 0)
			m.tabB[idxB] = n
			m.ctxs[3] = n
			insertLRU(m.tabB, &m.tBLRUHead, &m.tBLRUTail, idxB, n)
			m.tBCount++
		}
		// tabC -> ctx[9], indexed by b[-2] | (b[-3]<<8)
		idxC := uint16(m.hist[1]) | (uint16(m.hist[2]) << 8)
		if n := m.tabC[idxC]; n != nil {
			touchLRU(m.tabC, &m.tCLRUHead, &m.tCLRUTail, idxC, n)
			m.ctxs[9] = n
			if n.numSym != 0 {
				m.hasSym[9] = true
			}
		} else {
			n = m.allocCtxNode(nil, 0x50, 0)
			m.tabC[idxC] = n
			m.ctxs[9] = n
			insertLRU(m.tabC, &m.tCLRUHead, &m.tCLRUTail, idxC, n)
			m.tCCount++
		}
	} else {
		m.predPtr2 = &m.predCache2[(int(m.hist[2])<<8)|int(m.hist[1])]
		m.predPtr3 = &m.predCache3[(int(m.hist[3])<<8)|int(m.hist[2])]
	}

	// Hash-8 context (ctx[8]) when maxOrd > 7 (0x6B8C..0x6E93).
	if maxOrd > 7 {
		w0, w1 := m.histW0, m.histW1
		h8 := uint16((w1 << 1) ^ (w1 >> 14) ^ (w0 >> 16) ^ (w0 >> 1))
		n8 := m.tab8[h8]
		if n8 != nil {
			if n8.key0 != w0 || n8.key1 != w1 {
				var found *rkvCtxNode
				for prev := n8; prev.next != nil; prev = prev.next {
					if prev.next.key0 == w0 && prev.next.key1 == w1 {
						found = prev.next
						prev.next = found.next
						found.next = m.tab8[h8]
						m.tab8[h8] = found
						break
					}
				}
				n8 = found
			}
		}
		if n8 != nil {
			if h8 != m.t8LRUHead {
				if m.t8LRUTail == m.t8LRUHead && m.tab8[m.t8LRUHead] == nil {
					m.t8LRUTail = h8
					m.t8LRUHead = h8
					m.t8Next[h8] = h8
					m.t8Prev[h8] = h8
				} else {
					if m.t8LRUTail == h8 {
						nxt := m.t8Next[h8]
						m.t8LRUTail = nxt
						m.t8Prev[nxt] = nxt
					} else {
						m.t8Prev[m.t8Next[h8]] = m.t8Prev[h8]
						m.t8Next[m.t8Prev[h8]] = m.t8Next[h8]
					}
					m.t8Next[m.t8LRUHead] = h8
					m.t8Prev[h8] = m.t8LRUHead
					m.t8Next[h8] = h8
					m.t8LRUHead = h8
				}
			}
			m.ctxs[8] = n8
			if n8.numSym != 0 {
				m.hasSym[8] = true
			}
		} else {
			if h8 != m.t8LRUHead {
				if m.t8LRUTail == m.t8LRUHead && m.tab8[m.t8LRUHead] == nil {
					m.t8LRUTail = h8
					m.t8LRUHead = h8
					m.t8Next[h8] = h8
					m.t8Prev[h8] = h8
				} else {
					if m.tab8[h8] != nil {
						if m.t8LRUTail == h8 {
							nxt := m.t8Next[h8]
							m.t8LRUTail = nxt
							m.t8Prev[nxt] = nxt
						} else {
							m.t8Prev[m.t8Next[h8]] = m.t8Prev[h8]
							m.t8Next[m.t8Prev[h8]] = m.t8Next[h8]
						}
					}
					m.t8Next[m.t8LRUHead] = h8
					m.t8Prev[h8] = m.t8LRUHead
					m.t8Next[h8] = h8
					m.t8LRUHead = h8
				}
			}
			n8 = m.allocHash8Node(m.tab8[h8])
			m.tab8[h8] = n8
			m.ctxs[8] = n8
		}
	}

	// Order-1 static node (ctx[1]) (0x6E94..0x7014).
	idx1 := uint16(m.hist[0]) | ((uint16(m.hist[2]) << 1) & 0x100)
	n1 := &m.o1Nodes[idx1]
	m.ctxs[1] = n1
	if n1.numSym == 0 {
		if m.o1LRUTail == m.o1LRUHead {
			m.o1LRUTail = idx1
			m.o1LRUHead = idx1
			n1.lruNext = idx1
			n1.lruPrev = idx1
		} else {
			m.o1Nodes[m.o1LRUHead].lruNext = idx1
			n1.lruPrev = m.o1LRUHead
			n1.lruNext = idx1
			m.o1LRUHead = idx1
		}
	} else {
		if m.o1LRUHead != idx1 {
			if m.o1LRUTail == idx1 {
				nxt := n1.lruNext
				m.o1LRUTail = nxt
				m.o1Nodes[nxt].lruPrev = nxt
			} else {
				m.o1Nodes[n1.lruPrev].lruNext = n1.lruNext
				m.o1Nodes[n1.lruNext].lruPrev = n1.lruPrev
			}
			m.o1Nodes[m.o1LRUHead].lruNext = idx1
			n1.lruPrev = m.o1LRUHead
			n1.lruNext = idx1
			m.o1LRUHead = idx1
		}
		m.hasSym[1] = true
	}

	if m.mode > 4 {
		m.predPtrS1 = &m.predS1[m.hist[1]]
		m.predPtrS2 = &m.predS2[m.hist[2]]
		m.predPtrS3 = &m.predS3[m.hist[3]]
	}
	if m.o0Tot != 0 {
		m.hasSym[0] = true
	}
}

func rescaleCtxNode(n *rkvCtxNode, maxCap, step uint16) {
	n.tot = 0
	for s := n.head; s != nil; s = s.next {
		v := (s.freq + 1) >> 1
		s.freq = v
		n.tot += v
	}
	n.numSym = (n.numSym + 1) >> 1
	if int(n.limitShift)<<4 < int(maxCap) {
		n.limitShift += uint8(step >> 4)
	}
}

func (m *rkvPPMModel) updateCtxNode(ord int, sym byte) {
	n := m.ctxs[ord]
	if n == nil {
		return
	}
	found := false
	if m.hasSym[ord] && !m.tried[ord] {
		var prev *rkvSymNode
		for s := n.head; s != nil; s = s.next {
			if s.sym == sym {
				s.freq++
				if prev != nil {
					prev.next = s.next
					if s.next == nil {
						n.tail = prev
					}
					if s.freq > n.head.freq {
						s.next = n.head
						n.head = s
					} else {
						s.next = n.head.next
						if s.next == nil {
							n.tail = s
						}
						n.head.next = s
					}
				}
				n.tot++
				found = true
				break
			}
			prev = s
		}
	}
	if !found {
		s := m.allocSymNode()
		if n.head != nil {
			s.next = n.head.next
			if s.next == nil {
				n.tail = s
			}
			n.head.next = s
		} else {
			n.head = s
			n.tail = s
			s.next = nil
		}
		s.freq = 1
		s.sym = sym
		n.tot++
		n.numSym++
	}
	if int(n.tot) > int(n.limitShift)<<4 {
		rescaleCtxNode(n, rkvRescCap[ord], rkvRescStep[ord])
	}
}

// updateContexts replicates 0x5E50(this, startOrd, sym).
func (m *rkvPPMModel) updateContexts(startOrd int, sym byte) {
	if startOrd <= 3 {
		m.updateCtxNode(9, sym)
	} else if m.textHint && startOrd <= 6 {
		m.updateCtxNode(3, sym)
	}
	if startOrd == 0 {
		startOrd = 1
	}
	maxOrd := rkvMaxOrder[m.mode]
	for ord := startOrd; ord <= maxOrd; ord++ {
		m.updateCtxNode(ord, sym)
	}
}

func updatePredEntry(p *rkvPredEntry, sym byte) {
	if p == nil {
		return
	}
	if p.hit == 0 {
		p.hit = 1
		p.miss = 1
	} else {
		if int(p.hit)+int(p.miss) > 200 {
			p.hit = (p.hit + 1) >> 1
			p.miss = (p.miss + 1) >> 1
		}
		if p.sym == sym {
			p.hit++
		} else {
			p.miss++
		}
	}
	p.sym = sym
}

func (m *rkvPPMModel) updatePred23(sym byte) {
	updatePredEntry(m.predPtr2, sym)
	updatePredEntry(m.predPtr3, sym)
}

func (m *rkvPPMModel) updatePredS(sym byte) {
	updatePredEntry(m.predPtrS1, sym)
	updatePredEntry(m.predPtrS2, sym)
	updatePredEntry(m.predPtrS3, sym)
}

func (m *rkvPPMModel) ctxFlagsForOrder(ord int) int {
	switch ord {
	case 2:
		c, b := m.hist[2], m.hist[3]
		al := (c >> 5) | ((b & 0xC0) >> 3)
		return int(al) | (int(c&0x40) << 3) | (int(b&0x40) << 4)
	case 9:
		c, b := m.hist[1], m.hist[2]
		al := (c >> 5) | ((b & 0xC0) >> 3)
		return int(al) | (int(c&0x40) << 3) | (int(b&0x40) << 4)
	case 3:
		c, b := m.hist[3], m.hist[7]
		al := (c >> 5) | ((b & 0xC0) >> 3)
		return int(al) | (int(c&0x40) << 3) | (int(b&0x40) << 4)
	}
	v0 := int(m.hist[0]) - 1
	if v0 < 0 {
		v0 = 0
	}
	cx := (v0 >> 4) | ((int(m.hist[1]) >> 3) & 8)
	if ord > 4 {
		p := m.ctxs[rkvParentOrd[ord]]
		if p != nil && p.numSym > 1 {
			cx |= 0x110
		}
	}
	cx |= int(m.hist[0]&0x40) << 3
	cx |= int(m.hist[1]&0x40) << 4
	if ord > 3 {
		cx |= int(m.hist[2]&0x40) << 5
	}
	if ord > 5 {
		cx |= int(m.hist[3]&0x40) << 6
	}
	return cx
}

func (m *rkvPPMModel) decodeSEEEscape(val int32) bool {
	var prob uint32
	idx := (-val) / 4
	if idx > 0x19FF || val > 0 {
		prob = 1
	} else {
		prob = uint32(rkvExp2Tab[idx])
	}
	esc := m.ac.decodeBitProb13(prob)
	m.see.update(esc)
	return esc
}

// decodeOrder replicates 0xA184(this, ord). Returns sym (0..255) or -1 on escape.
func (m *rkvPPMModel) decodeOrder(ord int) int {
	if !m.hasSym[ord] {
		return -1
	}
	n := m.ctxs[ord]
	m.tried[ord] = true

	var sumTot uint32
	numSym := uint16(n.numSym)
	if m.useExcl {
		for s := n.head; s != nil; s = s.next {
			if m.excl[s.sym] != m.exclGen {
				sumTot += uint32(s.freq)
			}
		}
		if sumTot < uint32(numSym) {
			numSym = uint16(sumTot)
		}
	} else {
		sumTot = uint32(n.tot)
	}

	var esc bool
	if numSym == 0 {
		esc = true
	} else if numSym > 0xFF {
		esc = false
	} else {
		tClamp := int(sumTot & 0xFFFF)
		if tClamp > 0x1FF {
			tClamp = 0x1FF
		}
		val := m.see.estimate(
			int(sumTot&0xFFFF), int(numSym),
			m.ctxFlagsForOrder(ord), ord,
			int(rkvNumSymB1[numSym]), int(rkvTotB1[tClamp]),
			int(rkvNumSymB2[numSym]), int(rkvTotB2[tClamp]),
		)
		esc = m.decodeSEEEscape(val)
	}

	if esc {
		for s := n.head; s != nil; s = s.next {
			m.excl[s.sym] = m.exclGen
		}
		m.useExcl = true
		return -1
	}

	target := m.ac.getTarget(sumTot)
	var cum uint32
	var prev *rkvSymNode
	s := n.head
	if m.useExcl {
		for s != nil {
			if m.excl[s.sym] != m.exclGen {
				f := uint32(s.freq)
				if target < f {
					break
				}
				target -= f
				cum += f
			}
			prev = s
			s = s.next
		}
	} else {
		for s != nil {
			f := uint32(s.freq)
			if target < f {
				break
			}
			target -= f
			cum += f
			prev = s
			s = s.next
		}
	}
	if s == nil {
		return -1
	}

	oldFreq := uint32(s.freq)
	s.freq++
	if prev != nil {
		prev.next = s.next
		if s.next == nil {
			n.tail = prev
		}
		if s.freq > n.head.freq {
			s.next = n.head
			n.head = s
		} else {
			s.next = n.head.next
			if s.next == nil {
				n.tail = s
			}
			n.head.next = s
		}
	}
	n.tot++
	m.ac.removeSymbol(cum, oldFreq, sumTot)
	if int(n.tot) > int(n.limitShift)<<4 {
		rescaleCtxNode(n, rkvRescCap[ord], rkvRescStep[ord])
	}
	return int(s.sym)
}

// evalLOE replicates 0xA624(this, ord) (Local Order Estimation).
func (m *rkvPPMModel) evalLOE(ord int) int32 {
	if !m.hasSym[ord] || ord == 0 {
		return 0
	}
	n := m.ctxs[ord]
	tot := int(n.tot)
	numSym := int(n.numSym)
	headFreq := int(n.head.freq)
	score := rkvLog2(headFreq) - rkvLog2(tot)
	if numSym == 0 {
		return 1
	}
	if numSym > 0xFF {
		return score + 0x100000
	}
	tClamp := tot
	if tClamp > 0x1FF {
		tClamp = 0x1FF
	}
	seeVal := m.see.estimate(
		tot, numSym,
		m.ctxFlagsForOrder(ord), ord,
		int(rkvNumSymB1[numSym]), int(rkvTotB1[tClamp]),
		int(rkvNumSymB2[numSym]), int(rkvTotB2[tClamp]),
	)
	return seeVal + score + 0x100000
}

// decodePredSingle replicates 0x9F18 / 0x9C90.
func (m *rkvPPMModel) decodePredSingle(p *rkvPredEntry, adaptMiss, adaptHit *[256]uint16) int {
	if p == nil || p.hit <= 2 || m.excl[p.sym] == m.exclGen {
		return -1
	}
	hit := uint32(p.hit)
	miss := uint32(p.miss)
	var isHit bool
	if miss > 15 || hit > 15 {
		isHit = m.ac.decodeBitRatio(miss, hit+miss)
	} else {
		idx := (miss << 4) + hit
		am := adaptMiss[idx]
		ah := adaptHit[idx]
		if int(am)+int(ah) > 0x1C2 {
			adaptMiss[idx] = (am + 1) >> 1
			adaptHit[idx] = (ah + 1) >> 1
		}
		if am > 1 && ah > 1 {
			isHit = m.ac.decodeBitRatio(uint32(am), uint32(am)+uint32(ah))
		} else {
			isHit = m.ac.decodeBitRatio(miss, hit+miss)
		}
		if isHit {
			adaptHit[idx] += 4
		} else {
			adaptMiss[idx] += 4
		}
	}
	if isHit {
		return int(p.sym)
	}
	m.excl[p.sym] = m.exclGen
	return -1
}

// decodePred23 replicates 0xA13C.
func (m *rkvPPMModel) decodePred23() int {
	best := m.predPtr2
	p3 := m.predPtr3
	if int(p3.hit)*(int(best.hit)+int(best.miss)) > int(best.hit)*(int(p3.hit)+int(p3.miss)) {
		best = p3
	}
	return m.decodePredSingle(best, &m.adaptMissA, &m.adaptHitA)
}

// decodePredS replicates 0x9C90.
func (m *rkvPPMModel) decodePredS() int {
	best := m.predPtrS1
	for _, cand := range [2]*rkvPredEntry{m.predPtrS2, m.predPtrS3} {
		if int(cand.hit)*(int(best.hit)+int(best.miss)) > int(best.hit)*(int(cand.hit)+int(cand.miss)) {
			best = cand
		}
	}
	return m.decodePredSingle(best, &m.adaptMissB, &m.adaptHitB)
}

// decodeOrder0 replicates 0x9944.
func (m *rkvPPMModel) decodeOrder0() byte {
	if m.o0Tot > m.o0Cap {
		m.o0Tot = 0
		m.o0MaxF = 0
		for i := 0; i < 256; i++ {
			v := (m.o0Freq[i] + 1) >> 1
			m.o0Freq[i] = v
			m.o0Tot += v
			if v > m.o0MaxF {
				m.o0MaxF = v
			}
		}
		m.o0NumSym = (m.o0NumSym + 1) >> 1
		if m.o0Cap <= 0x707 {
			m.o0Cap += 0x14
		}
	}

	var esc bool
	if m.o0NumSym == 0 {
		esc = true
	} else if m.o0NumSym > 0xFF {
		esc = false
	} else {
		tClamp := int(m.o0Tot)
		if tClamp > 0x1FF {
			tClamp = 0x1FF
		}
		v0 := int(m.hist[0]) - 1
		if v0 < 0 {
			v0 = 0
		}
		b1 := m.hist[1] & 0x40
		flags0 := (v0 >> 4) | int(b1>>3) | (int(m.hist[0]&0x40) << 3) | (int(b1) << 4)
		val := m.see.estimate(
			int(m.o0Tot), int(m.o0NumSym),
			flags0, 0,
			int(rkvNumSymB1[m.o0NumSym]), int(rkvTotB1[tClamp]),
			int(rkvNumSymB2[m.o0NumSym]), int(rkvTotB2[tClamp]),
		)
		esc = m.decodeSEEEscape(val)
	}

	var sym int
	if !esc {
		var sumTot uint32
		for i := 0; i < 256; i++ {
			if m.excl[i] != m.exclGen {
				sumTot += uint32(m.o0Freq[i])
			}
		}
		if sumTot == 0 {
			return 0
		}
		target := m.ac.getTarget(sumTot)
		var cum uint32
		for i := 0; i < 256; i++ {
			if m.excl[i] != m.exclGen {
				f := uint32(m.o0Freq[i])
				if f > target {
					sym = i
					break
				}
				cum += f
				target -= f
			}
		}
		m.ac.removeSymbol(cum, uint32(m.o0Freq[sym]), sumTot)
	} else {
		m.o0NumSym++
		var cnt0 uint32
		for i := 0; i < 256; i++ {
			if m.excl[i] != m.exclGen && m.o0Freq[i] == 0 {
				cnt0++
			}
		}
		if cnt0 == 0 {
			return 0
		}
		target := m.ac.getTarget(cnt0)
		var cum uint32
		sym = 0
		for cum < target && sym <= 0xFF {
			if m.excl[sym] != m.exclGen && m.o0Freq[sym] == 0 {
				cum++
			}
			sym++
		}
		for sym <= 0xFF && (m.excl[sym] == m.exclGen || m.o0Freq[sym] != 0) {
			sym++
		}
		if sym > 0xFF {
			sym = 0
		}
		m.ac.removeSymbol(cum, 1, cnt0)
	}

	m.o0Freq[sym]++
	if m.o0Freq[sym] > m.o0MaxF {
		m.o0MaxF = m.o0Freq[sym]
	}
	m.o0Tot++
	return byte(sym)
}

// decode replicates 0xB824(this, ac, bufPos).
func (m *rkvPPMModel) decode(ac *rkvAC, buf []byte, pos int) byte {
	for i := 0; i < 8; i++ {
		m.hist[i] = buf[pos-1-i]
	}
	m.histW0 = uint32(buf[pos-4]) | (uint32(buf[pos-3]) << 8) | (uint32(buf[pos-2]) << 16) | (uint32(buf[pos-1]) << 24)
	m.histW1 = uint32(buf[pos-8]) | (uint32(buf[pos-7]) << 8) | (uint32(buf[pos-6]) << 16) | (uint32(buf[pos-5]) << 24)
	m.ac = ac
	m.useExcl = true

	oldGen := m.exclGen
	m.exclGen++
	if oldGen == 0xFF {
		m.excl = [256]byte{}
		m.exclGen++
	}

	m.lookupContexts()

	if m.mode <= 7 {
		// Modes -mb1 (4), -mb2 (5), -mb3 (6) (0xB8F5..0xBA33).
		if sym := m.decodeOrder(4); sym != -1 {
			return byte(sym)
		}
		if m.mode <= 5 {
			if sym := m.decodePred23(); sym != -1 {
				m.updateContexts(4, byte(sym))
				m.updatePred23(byte(sym))
				return byte(sym)
			}
		} else {
			bestOrd := 2
			if m.evalLOE(3) > m.evalLOE(2) {
				bestOrd = 3
			}
			if sym := m.decodeOrder(bestOrd); sym != -1 {
				m.ctxs[bestOrd] = nil
				m.updateContexts(2, byte(sym))
				return byte(sym)
			}
		}
		if sym := m.decodeOrder(1); sym != -1 {
			m.updateContexts(2, byte(sym))
			if m.mode <= 5 {
				m.updatePred23(byte(sym))
			}
			return byte(sym)
		}
		if m.mode > 4 {
			if sym := m.decodePredS(); sym != -1 {
				m.updateContexts(1, byte(sym))
				if m.mode <= 5 {
					m.updatePred23(byte(sym))
				}
				m.updatePredS(byte(sym))
				return byte(sym)
			}
		}
		sym := m.decodeOrder0()
		m.updateContexts(1, sym)
		if m.mode <= 5 {
			m.updatePred23(sym)
		}
		if m.mode > 4 {
			m.updatePredS(sym)
		}
		return sym
	}

	if m.mode > 11 {
		return 0
	}

	if m.mode == 8 {
		// Mode -mt1 (8) (0xBA46..0xBAEF).
		for ord := 6; ord >= 4; ord-- {
			if sym := m.decodeOrder(ord); sym != -1 {
				m.updateContexts(ord+1, byte(sym))
				return byte(sym)
			}
		}
		if sym := m.decodePred23(); sym != -1 {
			m.updateContexts(4, byte(sym))
			m.updatePred23(byte(sym))
			return byte(sym)
		}
		if sym := m.decodeOrder(1); sym != -1 {
			m.updateContexts(4, byte(sym))
			m.updatePred23(byte(sym))
			return byte(sym)
		}
		if sym := m.decodePredS(); sym != -1 {
			m.updateContexts(1, byte(sym))
			m.updatePred23(byte(sym))
			m.updatePredS(byte(sym))
			return byte(sym)
		}
		sym := m.decodeOrder0()
		m.updateContexts(1, sym)
		m.updatePred23(sym)
		m.updatePredS(sym)
		return sym
	}

	// Modes -mt2 (9) and -mt3 (10) (0xBAF0..0xBE18).
	var s8, s7, s6, s5, s4, s1, sExt int32
	bestExtOrd := 2
	if m.mode > 9 {
		s8 = m.evalLOE(8)
	}
	s7 = m.evalLOE(7)
	s6 = m.evalLOE(6)
	s5 = m.evalLOE(5)
	if m.textHint {
		sExt = m.evalLOE(2)
		if v := m.evalLOE(3); v > sExt {
			sExt = v
			bestExtOrd = 3
		}
		if v := m.evalLOE(9); v > sExt {
			sExt = v
			bestExtOrd = 9
		}
	}

	if m.mode > 9 && sExt <= s8+int32(rkvLog2Tab[8]) && s8 >= s7 && s8 >= s6 && s8 >= s5 {
		if sym := m.decodeOrder(8); sym != -1 {
			return byte(sym)
		}
	}
	s4 = m.evalLOE(4)
	if sExt <= s7+int32(rkvLog2Tab[5]) && s7 >= s6 && s7 >= s5 && s7 >= s4 {
		if sym := m.decodeOrder(7); sym != -1 {
			m.updateContexts(8, byte(sym))
			return byte(sym)
		}
	}
	if sExt <= s6+int32(rkvLog2Tab[4]) && s6 >= s5 && s6 >= s4 {
		if sym := m.decodeOrder(6); sym != -1 {
			m.updateContexts(7, byte(sym))
			return byte(sym)
		}
	}
	s1 = m.evalLOE(1)
	if sExt <= s5+int32(rkvLog2Tab[3]) && s5 >= s4 && s5 >= s1 {
		if sym := m.decodeOrder(5); sym != -1 {
			m.updateContexts(6, byte(sym))
			return byte(sym)
		}
	}
	if sExt <= s4+int32(rkvLog2Tab[2]) && s4 >= s1 {
		if sym := m.decodeOrder(4); sym != -1 {
			m.updateContexts(5, byte(sym))
			return byte(sym)
		}
	}
	if !m.textHint {
		bestExtOrd = 2
		sExt = m.evalLOE(2)
		if v := m.evalLOE(3); v > sExt {
			sExt = v
			bestExtOrd = 3
		}
		if v := m.evalLOE(9); v > sExt {
			sExt = v
			bestExtOrd = 9
		}
		sExt -= int32(rkvLog2Tab[10])
		if n := m.ctxs[bestExtOrd]; n == nil || n.head == nil || n.head.freq <= 3 {
			sExt = 0
		}
	}
	if sExt >= s1 {
		if sym := m.decodeOrder(bestExtOrd); sym != -1 {
			m.ctxs[bestExtOrd] = nil
			m.updateContexts(2, byte(sym))
			return byte(sym)
		}
	}
	if sym := m.decodeOrder(1); sym != -1 {
		m.updateContexts(2, byte(sym))
		return byte(sym)
	}
	if sym := m.decodePredS(); sym != -1 {
		m.updateContexts(1, byte(sym))
		m.updatePredS(byte(sym))
		return byte(sym)
	}
	sym := m.decodeOrder0()
	m.updateContexts(1, sym)
	m.updatePredS(sym)
	return sym
}

// =========================================================================
// Main RKIVE LZ77 + Arithmetic Stream Decoder (0x0ED28..0x0F6A0)
// =========================================================================

type rkvStreamDecoder struct {
	mode       int
	minMatch   int
	useHash2   bool
	bufSize    int
	table1Size int
	table2Size int

	ac        *rkvAC
	flagModel *rkvFlagModel
	lenModel1 *rkvFenwickModel
	lenModel2 *rkvFenwickModel
	posModel1 *rkvFenwickModel
	posModel2 *rkvFenwickModel
	fastLit   *rkvFastLitModel
	ppmLit    *rkvPPMModel

	buf  []byte
	wpos int
	rpos int

	pos1  [][]int
	len1  [][]byte
	head1 [256]int
	cnt1  [256]int

	pos2  [][]int
	len2  [][]byte
	head2 []int
	cnt2  []int

	deltaLast byte
}

func newRKVStreamDecoder(streamData []byte) (*rkvStreamDecoder, error) {
	if len(streamData) < 3 {
		return nil, fmt.Errorf("rkv: stream too short (%d bytes)", len(streamData))
	}
	bs := newRKVBitReader(streamData)
	mode := bs.readBitsLSB(4)
	bufSize := (bs.readBitsLSB(10) + 1) << 14
	table1Size := (bs.readBitsLSB(10) + 1) << 4

	if mode > 10 || mode == 3 || mode == 7 {
		return nil, fmt.Errorf("rkv: unsupported compression mode %d", mode)
	}
	if bufSize > 32<<20 || table1Size > 32768 {
		return nil, fmt.Errorf("rkv: invalid stream parameters (buf=%d, tab=%d)", bufSize, table1Size)
	}

	minMatch := 5
	switch mode {
	case 0, 1, 2:
		minMatch = 4
	case 4, 5, 6:
		minMatch = 5
	case 8:
		minMatch = 16
	case 9:
		minMatch = 22
	case 10:
		minMatch = 30
	}
	useHash2 := rkvUseHash2[mode]

	d := &rkvStreamDecoder{
		mode:       mode,
		minMatch:   minMatch,
		useHash2:   useHash2,
		bufSize:    bufSize,
		table1Size: table1Size,
		table2Size: 32,
		lenModel1:  newRKVFenwickModel(0x400, 0x4B0, 0xFA, 0x1F40),
		lenModel2:  newRKVFenwickModel(0x400, 0x4B0, 0xFA, 0x1F40),
		buf:        make([]byte, bufSize),
		wpos:       0x64,
		rpos:       0x64,
	}
	for i := 0; i < 0x64; i++ {
		d.buf[i] = 0x20
	}

	if useHash2 {
		d.flagModel = newRKVFlagModel(3)
	} else {
		d.flagModel = newRKVFlagModel(2)
	}

	// Allocate hash1 circular buffers in a single flat backing slice.
	pos1Flat := make([]int, 256*table1Size)
	len1Flat := make([]byte, 256*table1Size)
	d.pos1 = make([][]int, 256)
	d.len1 = make([][]byte, 256)
	for i := 0; i < 256; i++ {
		d.pos1[i] = pos1Flat[i*table1Size : (i+1)*table1Size]
		d.len1[i] = len1Flat[i*table1Size : (i+1)*table1Size]
	}

	if useHash2 {
		pos2Flat := make([]int, 8192*d.table2Size)
		len2Flat := make([]byte, 8192*d.table2Size)
		d.pos2 = make([][]int, 8192)
		d.len2 = make([][]byte, 8192)
		for i := 0; i < 8192; i++ {
			d.pos2[i] = pos2Flat[i*d.table2Size : (i+1)*d.table2Size]
			d.len2[i] = len2Flat[i*d.table2Size : (i+1)*d.table2Size]
		}
		d.head2 = make([]int, 8192)
		d.cnt2 = make([]int, 8192)
	}

	if mode > 3 {
		d.ppmLit = newRKVPPMModel(mode)
	} else {
		d.fastLit = newRKVFastLitModel()
	}

	p1Size := 1
	for p1Size < table1Size {
		p1Size <<= 1
	}
	d.posModel1 = newRKVFenwickModel(p1Size, 0x4B0, 0xE6, 0x1F40)
	if useHash2 {
		d.posModel2 = newRKVFenwickModel(32, 0x4B0, 0xE6, 0x1F40)
	}

	d.ac = newRKVAC(bs)
	return d, nil
}

func (d *rkvStreamDecoder) resetLitModel() {
	if d.mode > 3 {
		d.ppmLit.reset()
	} else {
		d.fastLit.reset()
	}
}

func (d *rkvStreamDecoder) setTextHint(v bool) {
	if d.mode > 3 && d.ppmLit != nil {
		d.ppmLit.textHint = v
	}
}

func (d *rkvStreamDecoder) h1(pos int) int {
	return ((int(d.buf[pos-2]) << 1) & 0x80) | int(d.buf[pos-1])
}

func (d *rkvStreamDecoder) h2(pos int) int {
	v1 := uint16(d.buf[pos-2]) | (uint16(d.buf[pos-3]) << 8)
	v2 := ((uint32(d.buf[pos-3]) << 8) | (uint32(d.buf[pos-4]) << 16)) >> 11
	return int((v1 ^ uint16(v2)) & 0x1FFF)
}

func (d *rkvStreamDecoder) insert1(pos int) {
	h := d.h1(pos)
	nh := d.head1[h] + 1
	if nh >= d.table1Size {
		nh -= d.table1Size
	}
	d.head1[h] = nh
	d.pos1[h][nh] = pos
	d.len1[h][nh] = 0
	if d.cnt1[h] < d.table1Size {
		d.cnt1[h]++
	}
}

func (d *rkvStreamDecoder) insert2(pos int) {
	if !d.useHash2 {
		return
	}
	h := d.h2(pos)
	nh := d.head2[h] + 1
	if nh >= d.table2Size {
		nh -= d.table2Size
	}
	d.head2[h] = nh
	d.pos2[h][nh] = pos
	d.len2[h][nh] = 0
	if d.cnt2[h] < d.table2Size {
		d.cnt2[h]++
	}
}

func (d *rkvStreamDecoder) decodeLit(pos int) byte {
	if d.mode > 3 {
		return d.ppmLit.decode(d.ac, d.buf, pos)
	}
	return d.fastLit.decode(d.ac, d.buf, pos)
}

func (d *rkvStreamDecoder) slide(shift int) {
	for b := 0; b < 256; b++ {
		hd := d.head1[b]
		cnt := d.cnt1[b]
		for c := hd; c > hd-cnt; c-- {
			s := c
			if s < 0 {
				s += d.table1Size
			}
			np := d.pos1[b][s] - shift
			d.pos1[b][s] = np
			if np < 8 {
				d.cnt1[b] = hd - c
				break
			}
		}
	}
	if d.useHash2 {
		for b := 0; b < 8192; b++ {
			hd := d.head2[b]
			cnt := d.cnt2[b]
			for c := hd; c > hd-cnt; c-- {
				s := c
				if s < 0 {
					s += d.table2Size
				}
				np := d.pos2[b][s] - shift
				d.pos2[b][s] = np
				if np < 8 {
					d.cnt2[b] = hd - c
					break
				}
			}
		}
	}
	copy(d.buf[0:], d.buf[shift:d.bufSize])
	d.wpos -= shift
	d.rpos -= shift
}

func (d *rkvStreamDecoder) decodeMore(want int) error {
	for d.wpos-d.rpos < want {
		if d.ac.bs.overrun > 64 {
			return fmt.Errorf("rkv: compressed stream exhausted")
		}
		h1 := d.h1(d.wpos)
		h2 := d.h2(d.wpos)
		flag := d.flagModel.decode(d.ac)
		if flag == 0 {
			d.insert2(d.wpos)
			d.insert1(d.wpos)
			d.buf[d.wpos] = d.decodeLit(d.wpos)
			d.wpos++
		} else {
			var src, mlen int
			if flag == 2 {
				if !d.useHash2 || d.cnt2[h2] == 0 {
					return fmt.Errorf("rkv: corrupt LZ match in empty hash2 bucket")
				}
				idx := 0
				if d.cnt2[h2] > 1 {
					idx = d.posModel2.decode(d.ac, d.cnt2[h2]-1)
				}
				if idx >= d.cnt2[h2] {
					return fmt.Errorf("rkv: corrupt LZ hash2 index %d >= %d", idx, d.cnt2[h2])
				}
				slot := d.head2[h2] - idx
				if slot < 0 {
					slot += d.table2Size
				}
				prevLen := int(d.len2[h2][slot])
				mlen = d.lenModel2.decode(d.ac, 0x3FF) + d.minMatch + prevLen - 2
				np := mlen - d.minMatch + 1
				if np > 0xFF {
					np = 0xFF
				}
				d.len2[h2][slot] = byte(np)
				src = d.pos2[h2][slot]
			} else {
				if d.cnt1[h1] == 0 {
					return fmt.Errorf("rkv: corrupt LZ match in empty hash1 bucket")
				}
				idx := 0
				if d.cnt1[h1] > 1 {
					idx = d.posModel1.decode(d.ac, d.cnt1[h1]-1)
				}
				if idx >= d.cnt1[h1] {
					return fmt.Errorf("rkv: corrupt LZ hash1 index %d >= %d", idx, d.cnt1[h1])
				}
				slot := d.head1[h1] - idx
				if slot < 0 {
					slot += d.table1Size
				}
				prevLen := int(d.len1[h1][slot])
				mlen = d.lenModel1.decode(d.ac, 0x3FF) + d.minMatch + prevLen - 2
				if idx < d.table1Size-3 {
					np := mlen - d.minMatch + 1
					if np > 0xFF {
						np = 0xFF
					}
					d.len1[h1][slot] = byte(np)
				}
				src = d.pos1[h1][slot]
			}

			if src < 0 || src >= d.wpos || mlen < 2 || d.wpos+mlen > d.bufSize {
				return fmt.Errorf("rkv: corrupt LZ match (src=%d wpos=%d len=%d buf=%d)", src, d.wpos, mlen, d.bufSize)
			}
			// First 2 bytes update both hash2 and hash1 (0xF3C3..0xF3F8).
			for i := 0; i < 2; i++ {
				d.insert2(d.wpos)
				d.insert1(d.wpos)
				d.buf[d.wpos] = d.buf[src]
				src++
				d.wpos++
				mlen--
			}
			// Remaining bytes update only hash2 (0xF400..0xF41A).
			for mlen > 0 {
				d.insert2(d.wpos)
				d.buf[d.wpos] = d.buf[src]
				src++
				d.wpos++
				mlen--
			}
		}

		if d.wpos > d.bufSize-0x800 {
			shift := d.bufSize >> 2
			if shift > 0x30D40 {
				shift = 0x30D40
			}
			d.slide(shift)
		}
	}
	return nil
}

func (d *rkvStreamDecoder) read(dst []byte) error {
	off := 0
	rem := len(dst)
	for rem > 0 {
		avail := d.wpos - d.rpos
		if avail == 0 {
			chunk := d.bufSize >> 1
			if rem < chunk {
				chunk = rem
			}
			if err := d.decodeMore(chunk); err != nil {
				return err
			}
			avail = d.wpos - d.rpos
			if avail == 0 {
				return fmt.Errorf("rkv: unexpected end of compressed stream")
			}
		}
		n := rem
		if avail < n {
			n = avail
		}
		copy(dst[off:off+n], d.buf[d.rpos:d.rpos+n])
		d.rpos += n
		off += n
		rem -= n
	}
	return nil
}

func (d *rkvStreamDecoder) readDelta(dst []byte) error {
	if err := d.read(dst); err != nil {
		return err
	}
	for i, v := range dst {
		d.deltaLast += v
		dst[i] = d.deltaLast
	}
	return nil
}
