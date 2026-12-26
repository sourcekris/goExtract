package uha

import "errors"

const (
	lzpSymbolCount = 319
	lzpByteCount   = 256
	lzpEscapeCtx   = 318
	lzpModelLimit  = 16384

	lzpCtxAllFF  = 314
	lzpCtxD1DF   = 315
	lzpCtxD3DF   = 316
	lzpCtxHighDF = 317

	lzpNoPos    uint32 = 0xFFFFFFFF
	lzpHashSize        = 262144
	lzpPairSize        = 65536
)

type lzpBinProb struct {
	split uint16
	total uint16
}

type lzpCtxModel struct {
	freq         [lzpSymbolCount][lzpByteCount]uint16
	tree         [lzpSymbolCount][lzpByteCount]uint16
	escapeWeight [lzpSymbolCount]uint16
}

type lzpHashEntry struct {
	position  uint32
	signature uint32
}

type lzpDecoder struct {
	rc    uhaRC
	model lzpCtxModel

	order    int
	ringMask uint32
	ringSize uint32
	ring     []byte

	hash          []lzpHashEntry
	hashSeen      []byte
	pairSeen      []byte
	lastPosByPair []uint32

	decisionProb [50]lzpBinProb
	rankProb     [10][512]uint16

	outPos             uint32
	matchRunCount      uint32
	lastPredictedPos   uint32
	previousLiteralPtr int
	lastWord           uint32
	ringWritePos       uint32
	lastMatchDistance  uint32
	lastAdjustment     byte
}

var lzpSeedDecisionProbs = [50]lzpBinProb{
	{11, 99}, {12, 99}, {13, 99}, {14, 99}, {14, 99}, {14, 99}, {14, 99}, {14, 99},
	{11, 99}, {12, 99}, {13, 99}, {14, 99}, {14, 99}, {14, 99}, {14, 99}, {14, 99},
	{11, 99}, {12, 99}, {13, 99}, {14, 99}, {14, 99}, {14, 99}, {14, 99}, {14, 99},
	{6, 99}, {7, 99}, {8, 99}, {9, 99}, {9, 99}, {9, 99}, {9, 99}, {9, 99},
	{6, 99}, {7, 99}, {8, 99}, {9, 99}, {9, 99}, {9, 99}, {9, 99}, {9, 99},
	{6, 99}, {7, 99}, {8, 99}, {9, 99}, {9, 99}, {9, 99}, {9, 99}, {9, 99},
	{49, 99}, {79, 99},
}

var lzpLastAdjTrans = [16]byte{6, 0, 6, 0, 6, 1, 6, 2, 6, 3, 6, 3, 7, 4, 7, 5}

var lzpRankNextState = [512]byte{
	0, 0, 0, 0, 0, 4, 0, 0, 3, 5, 0, 0, 2, 14, 0, 0,
	7, 9, 0, 0, 8, 12, 0, 0, 11, 13, 0, 0, 10, 30, 0, 0,
	15, 17, 0, 0, 16, 20, 0, 0, 19, 21, 0, 0, 18, 26, 0, 0,
	23, 25, 0, 0, 24, 28, 0, 0, 27, 29, 0, 0, 22, 62, 0, 0,
	31, 33, 0, 0, 32, 36, 0, 0, 35, 37, 0, 0, 34, 42, 0, 0,
	39, 41, 0, 0, 40, 44, 0, 0, 43, 45, 0, 0, 38, 54, 0, 0,
	47, 49, 0, 0, 48, 52, 0, 0, 51, 53, 0, 0, 50, 58, 0, 0,
	55, 57, 0, 0, 56, 60, 0, 0, 59, 61, 0, 0, 46, 254, 0, 0,
	63, 65, 0, 0, 64, 68, 0, 0, 67, 69, 0, 0, 66, 74, 0, 0,
	71, 73, 0, 0, 72, 76, 0, 0, 75, 77, 0, 0, 70, 86, 0, 0,
	79, 81, 0, 0, 80, 84, 0, 0, 83, 85, 0, 0, 82, 90, 0, 0,
	87, 89, 0, 0, 88, 92, 0, 0, 91, 93, 0, 0, 78, 110, 0, 0,
	95, 97, 0, 0, 96, 100, 0, 0, 99, 101, 0, 0, 98, 106, 0, 0,
	103, 105, 0, 0, 104, 108, 0, 0, 107, 109, 0, 0, 102, 118, 0, 0,
	111, 113, 0, 0, 112, 116, 0, 0, 115, 117, 0, 0, 114, 122, 0, 0,
	119, 121, 0, 0, 120, 124, 0, 0, 123, 125, 0, 0, 94, 190, 0, 0,
	127, 129, 0, 0, 128, 132, 0, 0, 131, 133, 0, 0, 130, 138, 0, 0,
	135, 137, 0, 0, 136, 140, 0, 0, 139, 141, 0, 0, 134, 150, 0, 0,
	143, 145, 0, 0, 144, 148, 0, 0, 147, 149, 0, 0, 146, 154, 0, 0,
	151, 153, 0, 0, 152, 156, 0, 0, 155, 157, 0, 0, 142, 174, 0, 0,
	159, 161, 0, 0, 160, 164, 0, 0, 163, 165, 0, 0, 162, 170, 0, 0,
	167, 169, 0, 0, 168, 172, 0, 0, 171, 173, 0, 0, 166, 182, 0, 0,
	175, 177, 0, 0, 176, 180, 0, 0, 179, 181, 0, 0, 178, 186, 0, 0,
	183, 185, 0, 0, 184, 188, 0, 0, 187, 189, 0, 0, 158, 222, 0, 0,
	191, 193, 0, 0, 192, 196, 0, 0, 195, 197, 0, 0, 194, 202, 0, 0,
	199, 201, 0, 0, 200, 204, 0, 0, 203, 205, 0, 0, 198, 214, 0, 0,
	207, 209, 0, 0, 208, 212, 0, 0, 211, 213, 0, 0, 210, 218, 0, 0,
	215, 217, 0, 0, 216, 220, 0, 0, 219, 221, 0, 0, 206, 238, 0, 0,
	223, 225, 0, 0, 224, 228, 0, 0, 227, 229, 0, 0, 226, 234, 0, 0,
	231, 233, 0, 0, 232, 236, 0, 0, 235, 237, 0, 0, 230, 246, 0, 0,
	239, 241, 0, 0, 240, 244, 0, 0, 243, 245, 0, 0, 242, 250, 0, 0,
	247, 249, 0, 0, 248, 252, 0, 0, 251, 253, 0, 0, 126, 0, 0, 0,
}

func lzpSeenToGroup(v byte) int {
	switch {
	case v <= 1:
		return 0
	case v <= 5:
		return int(v) - 1
	case v <= 7:
		return 5
	case v <= 11:
		return 6
	default:
		return 7
	}
}

func lzpTextClass(b byte) byte {
	if (b >= 133 && b <= 158) || (b >= 165 && b <= 190) {
		return 0
	}
	return 1
}

func (p *lzpBinProb) init(split, total uint16) {
	if split == 0 {
		split = 1
	}
	if total <= split {
		total = split + 1
	}
	p.split = split
	p.total = total
}

func (p *lzpBinProb) updateSyntheticOne() {
	p.total += 64
	if p.total >= lzpModelLimit {
		p.split = uint16((uint32(p.split) + 1) >> 1)
		p.total = uint16((uint32(p.total) + 2) >> 1)
		if p.split == 0 {
			p.split = 1
		}
		if p.total <= p.split {
			p.total = p.split + 1
		}
	}
}

func (p *lzpBinProb) decodeBit(rc *uhaRC) int {
	bit := rc.decodeBinary(uint32(p.split), uint32(p.total))
	if bit == 0 {
		p.split += 64
	}
	p.total += 64
	if p.total >= lzpModelLimit {
		p.split = uint16((uint32(p.split) + 1) >> 1)
		p.total = uint16((uint32(p.total) + 2) >> 1)
		if p.split == 0 {
			p.split = 1
		}
		if p.total <= p.split {
			p.total = p.split + 1
		}
	}
	return bit
}

func (m *lzpCtxModel) init() {
	m.freq = [lzpSymbolCount][lzpByteCount]uint16{}
	m.tree = [lzpSymbolCount][lzpByteCount]uint16{}
	m.escapeWeight = [lzpSymbolCount]uint16{}
	for s := 0; s < lzpByteCount; s++ {
		m.freq[lzpEscapeCtx][s] = 8
	}
	m.tree[lzpEscapeCtx][0] = lzpByteCount * 8
	for i := 1; i < lzpByteCount; i++ {
		m.tree[lzpEscapeCtx][i] = uint16((i & -i) * 8)
	}
	for c := 0; c < lzpSymbolCount-1; c++ {
		m.escapeWeight[c] = 1
	}
}

func (m *lzpCtxModel) addToContext(ctx, sym, delta int) {
	if ctx < 0 || ctx >= lzpSymbolCount || sym < 0 || sym >= lzpByteCount || delta <= 0 {
		return
	}
	v := uint32(m.freq[ctx][sym]) + uint32(delta)
	if v > 0xFFFF {
		v = 0xFFFF
	}
	m.freq[ctx][sym] = uint16(v)

	idx := byte(sym + 1)
	for idx != 0 {
		v = uint32(m.tree[ctx][idx]) + uint32(delta)
		if v > 0xFFFF {
			v = 0xFFFF
		}
		m.tree[ctx][idx] = uint16(v)
		idx = idx + (idx & -idx)
	}
	v = uint32(m.tree[ctx][0]) + uint32(delta)
	if v > 0xFFFF {
		v = 0xFFFF
	}
	m.tree[ctx][0] = uint16(v)
}

func (m *lzpCtxModel) totalOf(ctx, prev int) uint32 {
	if ctx < 0 || ctx >= lzpSymbolCount {
		ctx = lzpEscapeCtx
	}
	res := uint32(m.tree[ctx][0])
	if prev >= 0 && prev < lzpByteCount {
		fp := uint32(m.freq[ctx][prev])
		if res > fp {
			res -= fp
		} else {
			res = 0
		}
	}
	return res
}

func (m *lzpCtxModel) rebuildTree(ctx int) {
	var sum uint32
	for s := 0; s < lzpByteCount; s++ {
		sum += uint32(m.freq[ctx][s])
	}
	if sum <= 0xFFFF {
		var pre [lzpByteCount + 1]uint32
		for s := 0; s < lzpByteCount; s++ {
			pre[s+1] = pre[s] + uint32(m.freq[ctx][s])
		}
		m.tree[ctx][0] = uint16(sum)
		for i := 1; i < lzpByteCount; i++ {
			m.tree[ctx][i] = uint16(pre[i] - pre[i-(i&-i)])
		}
		return
	}
	m.tree[ctx] = [lzpByteCount]uint16{}
	m.tree[ctx][0] = 0xFFFF
	for i := 1; i < lzpByteCount; i++ {
		lowBit := i & -i
		var ssum uint32
		for s := i - lowBit; s < i; s++ {
			ssum += uint32(m.freq[ctx][s])
		}
		if ssum > 0xFFFF {
			ssum = 0xFFFF
		}
		m.tree[ctx][i] = uint16(ssum)
	}
}

func (m *lzpCtxModel) rescaleContext(ctx int) {
	for s := 0; s < lzpByteCount; s++ {
		f := m.freq[ctx][s]
		if f != 0 {
			m.freq[ctx][s] = uint16((uint32(f) + 1) >> 1)
		}
	}
	if ctx < lzpEscapeCtx {
		m.escapeWeight[ctx] = (m.escapeWeight[ctx] >> 2) + 1
	}
	m.rebuildTree(ctx)
}

func (m *lzpCtxModel) updateSymbol(ctx, sym int) {
	if ctx < 0 || ctx >= lzpSymbolCount || sym < 0 || sym >= lzpByteCount {
		return
	}
	if ctx != lzpEscapeCtx && m.freq[ctx][sym] == 0 {
		m.escapeWeight[ctx] += 32
		m.addToContext(lzpEscapeCtx, sym, 16)
		if m.tree[lzpEscapeCtx][0] >= lzpModelLimit {
			m.rescaleContext(lzpEscapeCtx)
		}
	}
	m.addToContext(ctx, sym, 32)
	if uint32(m.tree[ctx][0])+uint32(m.escapeWeight[ctx]) >= lzpModelLimit {
		m.rescaleContext(ctx)
	}
}

func (m *lzpCtxModel) selectDirect(ctx, prev int, total, threshold uint32) (int, uint32, uint32) {
	tree := &m.tree[ctx]
	freq := &m.freq[ctx]
	target := total - 1 - threshold
	pv := uint(0x1000)
	var fprev uint32
	if prev >= 0 && prev < lzpByteCount {
		pv = uint(prev)
		fprev = uint32(freq[pv])
	}
	var idx uint
	var acc uint32
	for bitmask := uint(128); bitmask != 0; bitmask >>= 1 {
		next := idx + bitmask
		v := acc + uint32(tree[next])
		var ex uint32
		if pv < next {
			ex = fprev
		}
		if v-ex <= target {
			idx = next
			acc = v
		}
	}
	p := acc
	if pv < idx {
		p -= fprev
	}
	f := uint32(freq[idx])
	if idx == pv || f == 0 || p > target || target >= p+f {
		return -1, 0, 0
	}
	return int(idx), total - p - f, total - p
}

func (m *lzpCtxModel) decodeSymbol(rc *uhaRC, ctx, prev int) int {
	if ctx < 0 || ctx >= lzpSymbolCount {
		ctx = lzpEscapeCtx
	}
	directTotal := m.totalOf(ctx, prev)
	if ctx == lzpEscapeCtx {
		if directTotal == 0 {
			directTotal = uint32(m.tree[lzpEscapeCtx][0])
		}
		th := rc.threshold(directTotal)
		if prev < 0 {
			idx := 0
			var acc uint32
			for bm := 128; bm != 0; bm >>= 1 {
				next := idx + bm
				if next < lzpByteCount {
					step := uint32(m.tree[lzpEscapeCtx][next])
					if acc+step <= th {
						idx = next
						acc += step
					}
				}
			}
			hi := acc + uint32(m.freq[lzpEscapeCtx][idx])
			if acc <= th && th < hi {
				rc.remove(acc, hi)
				return idx
			}
			rc.corrupt = true
			return 0
		}
		var acc uint32
		for idx := 0; idx < lzpByteCount; idx++ {
			if idx == prev {
				continue
			}
			step := uint32(m.freq[lzpEscapeCtx][idx])
			if step == 0 {
				continue
			}
			if th < acc+step {
				rc.remove(acc, acc+step)
				return idx
			}
			acc += step
		}
		rc.corrupt = true
		return 0
	}

	if directTotal != 0 {
		combined := directTotal + uint32(m.escapeWeight[ctx])
		th := rc.threshold(combined)
		if th < directTotal {
			s, lo, hi := m.selectDirect(ctx, prev, directTotal, th)
			if s < 0 {
				rc.corrupt = true
				return 0
			}
			rc.remove(lo, hi)
			return s
		}
		rc.remove(directTotal, combined)
	}

	// Excluded escape decode walking 255..0.
	f := &m.freq[ctx]
	e := &m.freq[lzpEscapeCtx]
	var g [lzpByteCount]uint16
	var total uint32
	for s := 0; s < lzpByteCount; s++ {
		if f[s] == 0 && s != prev {
			g[s] = e[s]
			total += uint32(e[s])
		}
	}
	if total == 0 {
		rc.corrupt = true
		return 0
	}
	th := rc.threshold(total)
	var acc uint32
	for s := lzpByteCount - 1; s >= 0; s-- {
		step := uint32(g[s])
		if step == 0 {
			continue
		}
		if th < acc+step {
			rc.remove(acc, acc+step)
			return s
		}
		acc += step
	}
	rc.corrupt = true
	return 0
}

func (d *lzpDecoder) literalContext() int {
	lo := byte(d.lastWord & 0xFF)
	hi := byte((d.lastWord >> 8) & 0xFF)
	pair := uint16(d.lastWord & 0xFFFF)
	if pair == 0xFFFF {
		return lzpCtxAllFF
	}
	if pair == 0xD1DF {
		return lzpCtxD1DF
	}
	if pair == 0xD3DF {
		return lzpCtxD3DF
	}
	if lo == 0xDF && lzpTextClass(hi) != 0 {
		return lzpCtxHighDF
	}
	if lzpTextClass(lo) == 0 && lzpTextClass(hi) != 0 {
		return int(lo) + 123
	}
	return int(lo)
}

func (d *lzpDecoder) putByte(out []byte, b byte) {
	out[d.outPos] = ^b
	d.ring[d.ringWritePos] = b
	if d.ringWritePos < 256 {
		d.ring[d.ringSize+d.ringWritePos] = b
	}
	d.lastWord = (d.lastWord << 8) | uint32(b)
	d.outPos++
	d.ringWritePos = (d.ringWritePos + 1) & d.ringMask
}

func (d *lzpDecoder) decodeRankSymbol(group int, seen byte) byte {
	if group < 0 {
		group = 0
	} else if group > 9 {
		group = 9
	}
	state := byte(6)
	result := byte(0xFF)
	for state != 0 {
		branch := 0
		if seen <= state {
			branch = 1
		}
		node := int(state) + branch*256
		p := &d.rankProb[group][node]
		bit := d.rc.decodeBit12(uint32(*p))
		if bit == 0 {
			*p = uint16(uint32(*p) + ((4096 - uint32(*p)) >> 6))
			result = state
		} else {
			*p = uint16(uint32(*p) - (uint32(*p) >> 6))
		}
		idx := int(state) * 2
		if result > state {
			idx++
		}
		state = lzpRankNextState[idx]
	}
	return result
}

func (d *lzpDecoder) candidatePair(pos uint32) uint16 {
	res := uint16(d.ring[pos&d.ringMask]) << 8
	nextPos := (pos + 1) & d.ringMask
	if nextPos != d.ringWritePos {
		res |= uint16(d.ring[nextPos])
	}
	return res
}

func (d *lzpDecoder) hasRecentEvidence(pos uint32) bool {
	b0 := d.ring[(pos-4)&d.ringMask]
	b1 := d.ring[(pos-3)&d.ringMask]
	b2 := d.ring[(pos-2)&d.ringMask]
	b3 := d.ring[(pos-1)&d.ringMask]
	recent := (uint32(b0) << 24) | (uint32(b1) << 16) | (uint32(b2) << 8) | uint32(b3)
	return (recent&0x0000FFFF) == (d.lastWord&0x0000FFFF) ||
		(recent&0xFFFF00FF) == (d.lastWord&0xFFFF00FF) ||
		(recent&0xFFFFFF00) == (d.lastWord&0xFFFFFF00)
}

func (d *lzpDecoder) tryMatch(out []byte, usize uint32) bool {
	h := (d.lastWord ^ (d.lastWord >> 13)) & 0x3FFFF
	entry := d.hash[h]
	wasSeen := d.hashSeen[h]
	curPair := uint16(d.lastWord & 0xFFFF)
	pairPos := d.lastPosByPair[curPair]

	d.lastPredictedPos = lzpNoPos
	predPos := lzpNoPos
	decisionIndex := 0
	hasHashCandidate := false

	if d.matchRunCount != 0 {
		predPos = (d.ringWritePos - d.lastMatchDistance) & d.ringMask
		decisionIndex = 48
		if d.matchRunCount > 2 {
			decisionIndex = 49
		}
	} else if entry.position != lzpNoPos && entry.signature == d.lastWord {
		predPos = entry.position & d.ringMask
		hasHashCandidate = true
		decisionIndex = 1
	} else {
		predPos = (d.ringWritePos - d.lastMatchDistance) & d.ringMask
		if ((predPos - d.ringWritePos) & d.ringMask) >= 0x104 {
			if d.hasRecentEvidence(predPos) {
				decisionIndex = 9
			}
		}
		if decisionIndex == 0 && pairPos != lzpNoPos {
			predPos = pairPos & d.ringMask
			decisionIndex = 17
		}
	}

	d.hash[h].position = d.ringWritePos
	d.hash[h].signature = d.lastWord
	d.lastPosByPair[curPair] = d.ringWritePos

	if decisionIndex == 0 || predPos == lzpNoPos {
		d.matchRunCount = 0
		return false
	}

	dist := (d.ringWritePos - predPos) & d.ringMask
	if ((predPos - d.ringWritePos) & d.ringMask) < 256 {
		d.matchRunCount = 0
		return false
	}

	if d.matchRunCount == 0 {
		if wasSeen == 0 {
			decisionIndex += 23
		} else {
			decisionIndex--
		}
		decisionIndex += int(d.lastAdjustment)
	}
	if decisionIndex < 0 {
		decisionIndex = 0
	} else if decisionIndex > 49 {
		decisionIndex = 49
	}

	if d.previousLiteralPtr >= 0 &&
		d.ring[uint32(d.previousLiteralPtr)&d.ringMask] == d.ring[predPos&d.ringMask] {
		d.decisionProb[decisionIndex].updateSyntheticOne()
		d.lastAdjustment = lzpLastAdjTrans[(d.lastAdjustment*2+1)&15]
		d.matchRunCount = 0
		return false
	}

	d.lastPredictedPos = predPos
	decisionBit := d.decisionProb[decisionIndex].decodeBit(&d.rc)
	d.lastAdjustment = lzpLastAdjTrans[(d.lastAdjustment*2+byte(decisionBit))&15]

	if decisionBit != 0 {
		d.hashSeen[h] = 0
		pair := d.candidatePair(predPos)
		d.pairSeen[pair] = 0
		d.matchRunCount = 0
		return false
	}

	pair := d.candidatePair(predPos)
	pairSeenCount := d.pairSeen[pair]
	var treeGroup int
	if d.matchRunCount != 0 {
		treeGroup = 8
		if d.matchRunCount > 2 {
			treeGroup = 9
		}
	} else if hasHashCandidate {
		treeGroup = lzpSeenToGroup(wasSeen)
	} else {
		treeGroup = lzpSeenToGroup(pairSeenCount)
	}

	lengthSym := d.decodeRankSymbol(treeGroup, pairSeenCount)
	d.hashSeen[h] = lengthSym
	d.pairSeen[pair] = lengthSym
	d.lastMatchDistance = dist
	d.lastPredictedPos = predPos

	avail := usize - d.outPos
	if lengthSym == 0xFF {
		if avail > 255 {
			avail = 255
		}
		d.previousLiteralPtr = -1
		d.matchRunCount++
	} else {
		if uint32(lengthSym) < avail {
			avail = uint32(lengthSym)
		}
		d.previousLiteralPtr = int((predPos + avail) & d.ringMask)
		d.matchRunCount = 0
	}
	if avail == 0 {
		return false
	}
	from := predPos
	for count := avail; count != 0 && d.outPos < usize; count-- {
		d.putByte(out, d.ring[from&d.ringMask])
		from = (from + 1) & d.ringMask
	}
	return true
}

func lzpAdvanceBoundary(usize, nextBoundary uint32, memberEnds []uint32, member *int) uint32 {
	target := usize
	if usize-nextBoundary > 0x10000 {
		target = nextBoundary + 0x10000
	}
	for *member < len(memberEnds) && memberEnds[*member] < target {
		*member++
	}
	if *member >= len(memberEnds) {
		return usize
	}
	nb := memberEnds[*member]
	if *member > 0 && *member < len(memberEnds)-1 {
		cur := memberEnds[*member] - memberEnds[*member-1]
		if cur < 0x4000 {
			for *member < len(memberEnds)-1 {
				nxt := memberEnds[*member+1] - memberEnds[*member]
				if nxt >= cur {
					break
				}
				*member++
				nb = memberEnds[*member]
				cur = nxt
			}
		}
	}
	return nb
}

func uhaLZPDecode(src []byte, order int, usize uint32, memberEnds []uint32, out []byte) error {
	if order < 8 || order > 23 {
		return errors.New("uha: invalid LZP order")
	}
	if uint32(len(out)) < usize {
		return errors.New("uha: LZP output buffer too small")
	}
	if usize == 0 {
		return nil
	}

	ringSize := uint32(1) << uint(order+2)
	d := &lzpDecoder{
		order:              order,
		ringSize:           ringSize,
		ringMask:           ringSize - 1,
		ring:               make([]byte, ringSize+256),
		hash:               make([]lzpHashEntry, lzpHashSize),
		hashSeen:           make([]byte, lzpHashSize),
		pairSeen:           make([]byte, lzpPairSize),
		lastPosByPair:      make([]uint32, lzpPairSize),
		lastPredictedPos:   lzpNoPos,
		previousLiteralPtr: -1,
		lastMatchDistance:  lzpNoPos,
	}
	d.rc.init(src)
	d.model.init()
	for i := range d.hash {
		d.hash[i] = lzpHashEntry{position: lzpNoPos, signature: lzpNoPos}
	}
	for i := range d.lastPosByPair {
		d.lastPosByPair[i] = lzpNoPos
	}
	for i := 0; i < 50; i++ {
		d.decisionProb[i].init(lzpSeedDecisionProbs[i].split, lzpSeedDecisionProbs[i].total)
	}
	initial := uint16(2560)
	for g := 0; g < 10; g++ {
		for n := 0; n < 512; n++ {
			d.rankProb[g][n] = initial
		}
		if initial > 64 {
			initial -= 64
		}
	}

	member := 0
	nextBoundary := lzpAdvanceBoundary(usize, 0, memberEnds, &member)

	for d.outPos < usize {
		if d.outPos >= nextBoundary {
			d.model.init()
			for i := 0; i < 50; i++ {
				d.decisionProb[i].split = (d.decisionProb[i].split + 7) >> 3
				d.decisionProb[i].total = (d.decisionProb[i].total + 15) >> 3
			}
			nextBoundary = lzpAdvanceBoundary(usize, nextBoundary, memberEnds, &member)
		}
		if d.rc.corrupt {
			return errors.New("uha: corrupt LZP stream")
		}
		if d.tryMatch(out, usize) {
			continue
		}
		if d.rc.corrupt {
			return errors.New("uha: corrupt LZP stream")
		}
		ctx := d.literalContext()
		predicted := -1
		if d.previousLiteralPtr >= 0 {
			predicted = int(d.ring[uint32(d.previousLiteralPtr)&d.ringMask])
		}
		sym := d.model.decodeSymbol(&d.rc, ctx, predicted)
		d.model.updateSymbol(ctx, sym)
		d.previousLiteralPtr = -1
		if d.lastPredictedPos != lzpNoPos && byte(sym) == d.ring[d.lastPredictedPos&d.ringMask] {
			d.previousLiteralPtr = int((d.lastPredictedPos + 1) & d.ringMask)
		}
		if d.rc.corrupt {
			return errors.New("uha: corrupt LZP stream")
		}
		d.putByte(out, byte(sym))
	}
	if d.rc.corrupt {
		return errors.New("uha: corrupt LZP stream")
	}
	return nil
}
