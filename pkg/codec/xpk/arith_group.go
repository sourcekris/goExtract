package xpk

import (
	"encoding/binary"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/cruncher"
)

func init() {
	RegisterSubCodec("LZCB", decLZCB)
	RegisterSubCodec("ARTM", decARTM)
	RegisterSubCodec("PPMQ", decPPMQ)
	RegisterSubCodec("SASC", decSXSC)
	RegisterSubCodec("SHSC", decSXSC)
	RegisterSubCodec("SHR3", decSHRX)
	RegisterSubCodec("SHRI", decSHRX)
}

// rangeDecoder implements the classic 16-bit binary arithmetic range decoder
// shared by XPK LZCB, ARTM, PPMQ, SASC, and SHSC.
type rangeDecoder struct {
	readBit func() (uint32, error)
	low     uint16
	high    uint16
	stream  uint16
}

func newRangeDecoder(readBit func() (uint32, error), initVal uint16) *rangeDecoder {
	return &rangeDecoder{
		readBit: readBit,
		low:     0,
		high:    0xffff,
		stream:  initVal,
	}
}

func (r *rangeDecoder) decode(length uint16) uint16 {
	return uint16(((uint32(r.stream-r.low)+1)*uint32(length) - 1) / (uint32(r.high-r.low) + 1))
}

func (r *rangeDecoder) scale(newLow, newHigh, newRange uint16) error {
	rng := uint32(r.high-r.low) + 1
	r.high = uint16((rng*uint32(newHigh))/uint32(newRange) + uint32(r.low) - 1)
	r.low = uint16((rng*uint32(newLow))/uint32(newRange) + uint32(r.low))

	doubleCtx := func(decr uint16) error {
		r.low -= decr
		r.high -= decr
		r.stream -= decr
		r.low <<= 1
		r.high = (r.high << 1) | 1
		b, err := r.readBit()
		if err != nil {
			return err
		}
		r.stream = (r.stream << 1) | uint16(b)
		return nil
	}

	for {
		if r.high < 0x8000 {
			if err := doubleCtx(0); err != nil {
				return err
			}
		} else if r.low >= 0x8000 {
			if err := doubleCtx(0x8000); err != nil {
				return err
			}
		} else if r.low >= 0x4000 && r.high < 0xc000 {
			if err := doubleCtx(0x4000); err != nil {
				return err
			}
		} else {
			break
		}
	}
	return nil
}

// freqTree is a binary Fenwick-like hierarchical sum tree over n symbols.
type freqTree struct {
	n            int
	levels       int
	levelOffsets []int
	levelSizes   []int
	tree         []uint16
}

func newFreqTree(n int) *freqTree {
	var offsets, sizes []int
	total := 0
	cur := n
	for {
		offsets = append(offsets, total)
		sizes = append(sizes, cur)
		total += cur
		if cur == 1 {
			break
		}
		cur = (cur + 1) >> 1
	}
	return &freqTree{
		n:            n,
		levels:       len(sizes),
		levelOffsets: offsets,
		levelSizes:   sizes,
		tree:         make([]uint16, total),
	}
}

func (t *freqTree) total() uint16 {
	return t.tree[len(t.tree)-1]
}

func (t *freqTree) at(sym uint16) uint16 {
	return t.tree[sym]
}

func (t *freqTree) add(sym uint16, delta int32) {
	idx := int(sym)
	for i := 0; i < t.levels; i++ {
		t.tree[t.levelOffsets[i]+idx] = uint16(int32(t.tree[t.levelOffsets[i]+idx]) + delta)
		idx >>= 1
	}
}

func (t *freqTree) set(sym uint16, val uint16) {
	delta := int32(val) - int32(t.tree[sym])
	if delta != 0 {
		t.add(sym, delta)
	}
}

func (t *freqTree) decode(val uint16) (sym, low, freq uint16, err error) {
	if val >= t.tree[len(t.tree)-1] {
		return 0, 0, 0, cruncher.ErrDecompress
	}
	var s int
	for i := t.levels - 2; ; i-- {
		tmp := t.tree[t.levelOffsets[i]+s]
		if s+1 < t.levelSizes[i] && val >= tmp {
			s++
			low += tmp
			val -= tmp
		}
		if i == 0 {
			break
		}
		s <<= 1
	}
	return uint16(s), low, t.tree[s], nil
}

// --- LZCB ---

type lzcbFreqDec struct {
	rd        *rangeDecoder
	tree      *freqTree
	maxSym    uint16
	threshold uint16
}

func newLZCBFreqDec(rd *rangeDecoder, maxSym uint16) *lzcbFreqDec {
	return &lzcbFreqDec{
		rd:        rd,
		tree:      newFreqTree(int(maxSym) + 1),
		maxSym:    maxSym,
		threshold: 1,
	}
}

func (f *lzcbFreqDec) decode(readFn func() (uint16, error)) (uint16, error) {
	tot := f.threshold + f.tree.total()
	val := f.rd.decode(tot)
	var sym uint16
	if val >= f.threshold {
		var low, freq uint16
		var err error
		sym, low, freq, err = f.tree.decode(val - f.threshold)
		if err != nil {
			return 0, err
		}
		if err := f.rd.scale(f.threshold+low, f.threshold+low+freq, tot); err != nil {
			return 0, err
		}
		if freq == 1 && f.threshold > 1 {
			f.threshold--
		}
	} else {
		if err := f.rd.scale(0, f.threshold, tot); err != nil {
			return 0, err
		}
		var err error
		sym, err = readFn()
		if err != nil {
			return 0, err
		}
		if sym == 0 && f.tree.at(0) != 0 {
			sym = f.maxSym
		}
		f.threshold++
	}
	f.tree.add(sym, 1)
	if f.threshold+f.tree.total() >= 0x3ffd {
		for i := uint16(0); i <= f.maxSym; i++ {
			f.tree.set(i, f.tree.at(i)>>1)
		}
		f.threshold = (f.threshold >> 1) + 1
	}
	return sym, nil
}

func decLZCB(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	if len(chunk) < 2 {
		return cruncher.ErrDecompress
	}
	in, err := cruncher.NewForwardInput(chunk, 0, len(chunk), 7)
	if err != nil {
		return err
	}
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)
	initVal, err := br.ReadBitsBE32(16)
	if err != nil {
		return err
	}
	rd := newRangeDecoder(func() (uint32, error) { return br.ReadBitsBE32(1) }, uint16(initVal))

	readByte := func() (uint16, error) {
		ret := rd.decode(0x100)
		if err := rd.scale(ret, ret+1, 0x100); err != nil {
			return 0, err
		}
		return ret, nil
	}
	readCount := func() (uint16, error) {
		ret := rd.decode(0x101)
		if err := rd.scale(ret, ret+1, 0x101); err != nil {
			return 0, err
		}
		return ret, nil
	}

	baseLit := newLZCBFreqDec(rd, 256)
	repCnt := newLZCBFreqDec(rd, 257)
	litCnt := newLZCBFreqDec(rd, 257)
	distDec := newLZCBFreqDec(rd, 256)
	var litDecs [256]*lzcbFreqDec

	first, err := baseLit.decode(readByte)
	if err != nil {
		return err
	}
	ch := byte(first)
	if err := out.WriteByte(ch); err != nil {
		return err
	}
	lastIsLit := true

	for !out.EOF() {
		cnt16, err := repCnt.decode(readCount)
		if err != nil {
			return err
		}
		cnt := uint32(cnt16)
		if cnt != 0 {
			if cnt == 0x100 {
				for {
					t, err := readByte()
					if err != nil {
						return err
					}
					cnt += uint32(t)
					if t != 0xff {
						break
					}
				}
			}
			if lastIsLit {
				cnt += 5
			} else {
				cnt += 4
			}
			hi, err := distDec.decode(readByte)
			if err != nil {
				return err
			}
			lo, err := readByte()
			if err != nil {
				return err
			}
			dist := (uint32(hi) << 8) | uint32(lo)
			if err := out.Copy(int(dist), int(cnt)); err != nil {
				return err
			}
			ch = dst[out.Offset()-1]
			lastIsLit = false
		} else {
			for {
				lc, err := litCnt.decode(readCount)
				if err != nil {
					return err
				}
				if lc == 0 {
					return cruncher.ErrDecompress
				}
				for i := uint16(0); i < lc; i++ {
					ld := litDecs[ch]
					if ld == nil {
						ld = newLZCBFreqDec(rd, 256)
						litDecs[ch] = ld
					}
					v, err := ld.decode(func() (uint16, error) { return baseLit.decode(readByte) })
					if err != nil {
						return err
					}
					ch = byte(v)
					if err := out.WriteByte(ch); err != nil {
						return err
					}
				}
				if lc != 0x100 {
					break
				}
			}
			lastIsLit = true
		}
	}
	return nil
}

// --- ARTM ---

func decARTM(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	if len(chunk) < 2 {
		return cruncher.ErrDecompress
	}
	in, err := cruncher.NewForwardInput(chunk, 0, len(chunk), 3)
	if err != nil {
		return err
	}
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}
	br := cruncher.NewLSBBitReader(in)
	initRaw, err := br.ReadBits8(16)
	if err != nil {
		return err
	}
	rd := newRangeDecoder(func() (uint32, error) { return br.ReadBits8(1) }, uint16(cruncher.RotateBits(initRaw, 16)))

	tree := newFreqTree(257)
	var chars [257]byte
	for i := uint16(0); i < 257; i++ {
		tree.add(i, 1)
		chars[i] = byte(256 - i)
	}

	for !out.EOF() {
		tot := tree.total()
		val := rd.decode(tot)
		sym, low, freq, err := tree.decode(val)
		if err != nil || sym == 0 {
			return cruncher.ErrDecompress
		}
		if err := rd.scale(low, low+freq, tot); err != nil {
			return err
		}
		if err := out.WriteByte(chars[sym]); err != nil {
			return err
		}
		if tree.total() == 0x3fff {
			for i := uint16(1); i <= 256; i++ {
				tree.set(i, (tree.at(i)+1)>>1)
			}
		}
		i := sym
		for i < 256 && tree.at(i+1) == tree.at(i) {
			i++
		}
		if i != sym {
			chars[sym], chars[i] = chars[i], chars[sym]
		}
		tree.add(i, 1)
	}
	return nil
}

// --- PPMQ ---

type ppmqInclusion struct {
	tree     *freqTree
	excluded []uint8
	onInc    func(uint8)
	onExc    func(uint8)
}

func newPPMQInclusion() *ppmqInclusion {
	inc := &ppmqInclusion{
		tree:     newFreqTree(256),
		excluded: make([]uint8, 0, 256),
	}
	for i := uint16(0); i < 256; i++ {
		inc.tree.set(i, 1)
	}
	return inc
}

func (inc *ppmqInclusion) reset() {
	for _, s := range inc.excluded {
		inc.tree.set(uint16(s), 1)
		if inc.onInc != nil {
			inc.onInc(s)
		}
	}
	inc.excluded = inc.excluded[:0]
}

func (inc *ppmqInclusion) exclude(sym uint8) {
	if inc.tree.at(uint16(sym)) != 0 {
		inc.tree.set(uint16(sym), 0)
		inc.excluded = append(inc.excluded, sym)
		if inc.onExc != nil {
			inc.onExc(sym)
		}
	}
}

func (inc *ppmqInclusion) isIncluded(sym uint8) bool {
	return inc.tree.at(uint16(sym)) != 0
}

type ppmqNode struct {
	freq   uint16
	symbol uint8
}

type ppmqSparseList struct {
	nodes []ppmqNode
}

func (l *ppmqSparseList) total(inc *ppmqInclusion) uint16 {
	var ret uint16
	for i := range l.nodes {
		if inc.isIncluded(l.nodes[i].symbol) {
			ret += l.nodes[i].freq
		}
	}
	return ret
}

func (l *ppmqSparseList) excludeAll(inc *ppmqInclusion) {
	for i := range l.nodes {
		inc.exclude(l.nodes[i].symbol)
	}
}

func (l *ppmqSparseList) scale() {
	n := 0
	for i := range l.nodes {
		f := l.nodes[i].freq >> 1
		if f != 0 {
			l.nodes[n] = ppmqNode{freq: f, symbol: l.nodes[i].symbol}
			n++
		}
	}
	l.nodes = l.nodes[:n]
}

func (l *ppmqSparseList) decode(inc *ppmqInclusion, val uint16) (node *ppmqNode, low, freq uint16, err error) {
	var tmp uint16
	for i := range l.nodes {
		nd := l.nodes[i]
		if inc.isIncluded(nd.symbol) {
			if val < tmp+nd.freq {
				low = tmp
				freq = nd.freq
				copy(l.nodes[1:i+1], l.nodes[0:i])
				l.nodes[0] = nd
				return &l.nodes[0], low, freq, nil
			}
			tmp += nd.freq
		}
	}
	return nil, 0, 0, cruncher.ErrDecompress
}

func (l *ppmqSparseList) addNew(sym uint8) {
	l.nodes = append(l.nodes, ppmqNode{})
	copy(l.nodes[1:], l.nodes[0:len(l.nodes)-1])
	l.nodes[0] = ppmqNode{freq: 1, symbol: sym}
}

type ppmqCtx struct {
	escapeFreq uint16
	nodes      ppmqSparseList
}

type ppmqKey2 struct {
	a uint32
	b uint16
	c uint8
}

type ppmqKey1 struct {
	a uint32
	b uint16
}

type ppmqModel interface {
	decode(history uint32, history5 uint8) (uint8, bool, error)
	mark(ch uint8)
}

type ppmqModel2 struct {
	rd       *rangeDecoder
	inc      *ppmqInclusion
	cf       func(uint32, uint8) ppmqKey2
	addNew   bool
	delayed  ppmqKey2
	contexts map[ppmqKey2]*ppmqCtx
	freqs    [32][18]uint16
	totals   [32][18]uint16
}

func newPPMQModel2(rd *rangeDecoder, inc *ppmqInclusion, cf func(uint32, uint8) ppmqKey2) *ppmqModel2 {
	m := &ppmqModel2{
		rd:       rd,
		inc:      inc,
		cf:       cf,
		contexts: make(map[ppmqKey2]*ppmqCtx, 256),
	}
	for i := 0; i < 32; i++ {
		for j := 0; j < 18; j++ {
			m.freqs[i][j] = 1
			if j != 0 {
				m.totals[i][j] = uint16((j << 2) + 1)
			} else {
				m.totals[i][j] = 2
			}
		}
	}
	return m
}

func (m *ppmqModel2) decode(history uint32, history5 uint8) (uint8, bool, error) {
	key := m.cf(history, history5)
	scaleCtx := func(ctx *ppmqCtx, tot uint16) {
		if tot+ctx.escapeFreq == 0x4000 {
			ctx.escapeFreq = (ctx.escapeFreq >> 1) + 1
			ctx.nodes.scale()
		}
	}
	if ctx, ok := m.contexts[key]; ok {
		if len(ctx.nodes.nodes) == 1 {
			nd := &ctx.nodes.nodes[0]
			cnt := nd.freq
			if cnt > 17 {
				cnt = 17
			}
			idx := key.a & 0x1f
			if m.totals[idx][cnt] > 16300 {
				m.freqs[idx][cnt] >>= 1
				m.totals[idx][cnt] >>= 1
				if m.freqs[idx][cnt] == 0 {
					m.freqs[idx][cnt]++
					m.totals[idx][cnt] += 20
				}
			}
			if nd.freq > 16300 {
				nd.freq >>= 1
			}
			if m.inc.isIncluded(nd.symbol) {
				freq := m.freqs[idx][cnt]
				tot := m.totals[idx][cnt]
				val := m.rd.decode(tot)
				if val < freq {
					if err := m.rd.scale(0, freq, tot); err != nil {
						return 0, false, err
					}
					m.inc.exclude(nd.symbol)
				} else {
					if err := m.rd.scale(freq, tot, tot); err != nil {
						return 0, false, err
					}
					nd.freq++
					m.totals[idx][cnt] += 20
					return nd.symbol, true, nil
				}
			}
			ctx.escapeFreq++
			m.freqs[idx][cnt] += 20
			m.totals[idx][cnt] += 20
			m.delayed = key
			m.addNew = true
			return 0, false, nil
		}
		tot := ctx.nodes.total(m.inc)
		val := m.rd.decode(tot + ctx.escapeFreq)
		if val < ctx.escapeFreq {
			if err := m.rd.scale(0, ctx.escapeFreq, tot+ctx.escapeFreq); err != nil {
				return 0, false, err
			}
			ctx.nodes.excludeAll(m.inc)
			ctx.escapeFreq++
			scaleCtx(ctx, tot)
			m.delayed = key
			m.addNew = true
			return 0, false, nil
		}
		nd, low, freq, err := ctx.nodes.decode(m.inc, val-ctx.escapeFreq)
		if err != nil {
			return 0, false, err
		}
		if err := m.rd.scale(ctx.escapeFreq+low, ctx.escapeFreq+low+freq, tot+ctx.escapeFreq); err != nil {
			return 0, false, err
		}
		if nd.freq == 1 && ctx.escapeFreq > 1 {
			ctx.escapeFreq--
		}
		nd.freq++
		ch := nd.symbol
		scaleCtx(ctx, tot+1)
		return ch, true, nil
	}
	m.delayed = key
	m.addNew = true
	return 0, false, nil
}

func (m *ppmqModel2) mark(ch uint8) {
	if !m.addNew {
		return
	}
	if ctx, ok := m.contexts[m.delayed]; ok {
		ctx.nodes.addNew(ch)
	} else {
		c := &ppmqCtx{escapeFreq: 1}
		c.nodes.addNew(ch)
		m.contexts[m.delayed] = c
	}
	m.addNew = false
}

type ppmqModel1 struct {
	rd       *rangeDecoder
	inc      *ppmqInclusion
	cf       func(uint32) ppmqKey1
	addNew   bool
	delayed  ppmqKey1
	contexts map[ppmqKey1]*ppmqCtx
}

func newPPMQModel1(rd *rangeDecoder, inc *ppmqInclusion, cf func(uint32) ppmqKey1) *ppmqModel1 {
	return &ppmqModel1{
		rd:       rd,
		inc:      inc,
		cf:       cf,
		contexts: make(map[ppmqKey1]*ppmqCtx, 256),
	}
}

func (m *ppmqModel1) decode(history uint32, _ uint8) (uint8, bool, error) {
	key := m.cf(history)
	scaleCtx := func(ctx *ppmqCtx, tot uint16) {
		if tot+ctx.escapeFreq == 0x4000 {
			ctx.escapeFreq = (ctx.escapeFreq >> 1) + 1
			ctx.nodes.scale()
		}
	}
	if ctx, ok := m.contexts[key]; ok {
		tot := ctx.nodes.total(m.inc)
		val := m.rd.decode(tot + ctx.escapeFreq)
		if val < ctx.escapeFreq {
			if err := m.rd.scale(0, ctx.escapeFreq, tot+ctx.escapeFreq); err != nil {
				return 0, false, err
			}
			ctx.nodes.excludeAll(m.inc)
			ctx.escapeFreq++
			scaleCtx(ctx, tot)
			m.delayed = key
			m.addNew = true
			return 0, false, nil
		}
		nd, low, freq, err := ctx.nodes.decode(m.inc, val-ctx.escapeFreq)
		if err != nil {
			return 0, false, err
		}
		if err := m.rd.scale(ctx.escapeFreq+low, ctx.escapeFreq+low+freq, tot+ctx.escapeFreq); err != nil {
			return 0, false, err
		}
		if nd.freq == 1 && ctx.escapeFreq > 1 {
			ctx.escapeFreq--
		}
		nd.freq++
		ch := nd.symbol
		scaleCtx(ctx, tot+1)
		return ch, true, nil
	}
	m.delayed = key
	m.addNew = true
	return 0, false, nil
}

func (m *ppmqModel1) mark(ch uint8) {
	if !m.addNew {
		return
	}
	if ctx, ok := m.contexts[m.delayed]; ok {
		ctx.nodes.addNew(ch)
	} else {
		c := &ppmqCtx{escapeFreq: 1}
		c.nodes.addNew(ch)
		m.contexts[m.delayed] = c
	}
	m.addNew = false
}

type ppmqModel0 struct {
	rd         *rangeDecoder
	inc        *ppmqInclusion
	tree       *freqTree
	charCounts [256]uint16
	escapeFreq uint16
}

func newPPMQModel0(rd *rangeDecoder, inc *ppmqInclusion) *ppmqModel0 {
	m := &ppmqModel0{
		rd:         rd,
		inc:        inc,
		tree:       newFreqTree(256),
		escapeFreq: 1,
	}
	inc.onInc = func(sym uint8) {
		m.tree.set(uint16(sym), m.charCounts[sym])
	}
	inc.onExc = func(sym uint8) {
		m.tree.set(uint16(sym), 0)
	}
	return m
}

func (m *ppmqModel0) decode(_ uint32, _ uint8) (uint8, bool, error) {
	tot := m.tree.total() + m.escapeFreq
	val := m.rd.decode(tot)
	if val < m.escapeFreq {
		if err := m.rd.scale(0, m.escapeFreq, tot); err != nil {
			return 0, false, err
		}
		for i := 0; i < 256; i++ {
			if m.tree.at(uint16(i)) != 0 {
				m.inc.exclude(uint8(i))
			}
		}
		incTot := m.inc.tree.total()
		fbVal := m.rd.decode(incTot)
		sym, low, freq, err := m.inc.tree.decode(fbVal)
		if err != nil {
			return 0, false, err
		}
		if err := m.rd.scale(low, low+freq, incTot); err != nil {
			return 0, false, err
		}
		if m.inc.isIncluded(uint8(sym)) {
			m.tree.set(sym, 1)
		}
		m.charCounts[sym] = 1
		m.escapeFreq++
		return uint8(sym), true, nil
	}
	sym, low, freq, err := m.tree.decode(val - m.escapeFreq)
	if err != nil {
		return 0, false, err
	}
	if err := m.rd.scale(m.escapeFreq+low, m.escapeFreq+low+freq, tot); err != nil {
		return 0, false, err
	}
	switch m.tree.at(sym) {
	case 0:
		m.escapeFreq++
	case 1:
		if m.escapeFreq > 1 {
			m.escapeFreq--
		}
	}
	if m.inc.isIncluded(uint8(sym)) {
		m.tree.add(sym, 1)
	}
	m.charCounts[sym]++
	return uint8(sym), true, nil
}

func (m *ppmqModel0) mark(_ uint8) {}

func decPPMQ(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	in, err := cruncher.NewForwardInput(chunk, 0, len(chunk), 16)
	if err != nil {
		return err
	}
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)

	var history uint32
	var history5 uint8
	addHist := func(ch uint8) {
		history5 = uint8(history >> 24)
		history = (history << 8) | uint32(ch)
	}

	for i := 0; i < 5; i++ {
		if out.EOF() {
			return nil
		}
		v, err := br.ReadBitsBE32(8)
		if err != nil {
			return err
		}
		ch := uint8(v)
		if err := out.WriteByte(ch); err != nil {
			return err
		}
		addHist(ch)
	}

	initVal, err := br.ReadBitsBE32(16)
	if err != nil {
		return err
	}
	rd := newRangeDecoder(func() (uint32, error) { return br.ReadBitsBE32(1) }, uint16(initVal))
	inc := newPPMQInclusion()

	models := []ppmqModel{
		newPPMQModel2(rd, inc, func(c uint32, c5 uint8) ppmqKey2 { return ppmqKey2{c, uint16(c ^ (c >> 15)), c5} }),
		newPPMQModel2(rd, inc, func(c uint32, _ uint8) ppmqKey2 { return ppmqKey2{c, uint16(c ^ (c >> 15)), 0} }),
		newPPMQModel1(rd, inc, func(c uint32) ppmqKey1 { return ppmqKey1{c & 0xffffff, uint16(c ^ (c >> 7))} }),
		newPPMQModel1(rd, inc, func(c uint32) ppmqKey1 { return ppmqKey1{c & 0xffff, uint16(c & 0xffff)} }),
		newPPMQModel1(rd, inc, func(c uint32) ppmqKey1 { return ppmqKey1{c & 0xff, uint16(c & 0xff)} }),
		newPPMQModel0(rd, inc),
	}

	for !out.EOF() {
		inc.reset()
		for idx, m := range models {
			ch, ok, err := m.decode(history, history5)
			if err != nil {
				return err
			}
			if ok {
				for j := 0; j < idx; j++ {
					models[j].mark(ch)
				}
				addHist(ch)
				if err := out.WriteByte(ch); err != nil {
					return err
				}
				break
			}
		}
	}
	return nil
}

// --- SASC / SHSC ---

func decSXSC(fourcc string, chunk, dst, _ []byte, _ *any, _ int) error {
	isHSC := fourcc == "SHSC"
	in, err := cruncher.NewForwardInput(chunk, 0, len(chunk), 3)
	if err != nil {
		return err
	}
	mode, err := in.ReadByte()
	if err != nil {
		return err
	}

	target := dst
	var tmpBuf []byte
	if mode >= 2 {
		tmpBuf = make([]byte, len(dst))
		target = tmpBuf
	}
	if isHSC {
		err = decompressHSC(target, in)
	} else {
		err = decompressASC(target, in)
	}
	if err != nil {
		return err
	}

	switch mode {
	case 0:
		// no delta
	case 1:
		archiveutil.UndoDelta(dst, 1)
	case 2:
		length := len(dst)
		var ctr byte
		for i, j := 0, 0; j < length; i, j = i+1, j+2 {
			ctr += tmpBuf[i]
			dst[j] = ctr
			if j+1 < length {
				dst[j+1] = tmpBuf[(length>>1)+i]
			}
		}
		if (length & 1) != 0 {
			dst[length-1] = tmpBuf[length-1]
		}
	case 3:
		length := len(dst)
		var ctr byte
		for i, j := 0, 0; j < length; i, j = i+1, j+2 {
			if j+1 < length {
				dst[j] = tmpBuf[(length>>1)+i]
				ctr += tmpBuf[i]
				dst[j+1] = ctr
			}
		}
		if (length & 1) != 0 {
			dst[length-1] = tmpBuf[length-1]
		}
	default:
		return cruncher.ErrDecompress
	}
	return nil
}

func decompressASC(dst []byte, in *cruncher.ForwardInput) error {
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}
	b0, err := in.ReadByte()
	if err != nil {
		return err
	}
	b1, err := in.ReadByte()
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)
	rd := newRangeDecoder(func() (uint32, error) { return br.ReadBits8(1) }, (uint16(b0)<<8)|uint16(b1))

	bitThresh1 := [4]uint16{40, 40, 40, 40}
	bitThresh2 := [4]uint16{40, 40, 40, 40}
	var bitPos uint32

	initTable := func(tbl []uint16, initVal uint16) {
		length := (len(tbl) + 1) >> 1
		for i := 0; i < length; i++ {
			tbl[i] = initVal
		}
		for j, i := 0, length; i < length*2-1; i, j = i+1, j+2 {
			tbl[i] = tbl[j] + tbl[j+1]
		}
	}
	updateTable := func(tbl []uint16, maxV uint16, index uint16, val int16) {
		length := (len(tbl) + 1) >> 1
		for i := int(index); i < length*2-1; i = (i >> 1) + length {
			tbl[i] = uint16(int32(tbl[i]) + int32(val))
		}
		if tbl[length*2-2] >= maxV {
			for i := 0; i < length; i++ {
				if tbl[i] > 1 {
					tbl[i] >>= 1
				}
			}
			for j, i := 0, length; i < length*2-1; i, j = i+1, j+2 {
				tbl[i] = tbl[j] + tbl[j+1]
			}
		}
	}
	decodeSym := func(tbl []uint16, val uint16) (uint16, uint16) {
		length := (len(tbl) + 1) >> 1
		var thresh uint32
		i := length*2 - 4
		for i >= length {
			child := (i - length) << 1
			if uint32(val)-thresh >= uint32(tbl[i]) {
				thresh += uint32(tbl[i])
				child += 2
			}
			i = child
		}
		if uint32(val)-thresh >= uint32(tbl[i]) {
			thresh += uint32(tbl[i])
			i++
		}
		return uint16(i), uint16(thresh)
	}

	litInit := make([]uint16, 256*2-1)
	litDyn := make([]uint16, 256*2-1)
	litThresh := uint16(1)
	initTable(litInit, 1)
	initTable(litDyn, 0)

	distCodes := make([]uint16, 16*2-1)
	cntInit := make([]uint16, 64*2-1)
	cntDyn := make([]uint16, 64*2-1)
	cntThresh := uint16(8)
	initTable(distCodes, 0)
	initTable(cntInit, 1)
	initTable(cntDyn, 0)

	updateTable(distCodes, 6000, 0, 24)
	var distIdx uint32

	twoStep := func(initTbl, dynTbl []uint16, thresh *uint16, maxV, step, updRange uint16) (uint16, error) {
		dynTot := dynTbl[len(dynTbl)-1]
		val := rd.decode(dynTot + *thresh)
		var ret uint16
		if val < dynTot {
			var low uint16
			ret, low = decodeSym(dynTbl, val)
			if err := rd.scale(low, low+dynTbl[ret], dynTot+*thresh); err != nil {
				return 0, err
			}
		} else {
			if err := rd.scale(dynTot, dynTot+*thresh, dynTot+*thresh); err != nil {
				return 0, err
			}
			initTot := initTbl[len(initTbl)-1]
			val = rd.decode(initTot)
			var low uint16
			ret, low = decodeSym(initTbl, val)
			if err := rd.scale(low, low+initTbl[ret], initTot); err != nil {
				return 0, err
			}
			updateTable(initTbl, 65535, ret, -int16(initTbl[ret]))
			if initTbl[len(initTbl)-1] != 0 {
				*thresh += step
			} else {
				*thresh = 0
			}
			start := uint16(0)
			if ret > updRange {
				start = ret - updRange
			}
			end := uint16((len(initTbl)+1)>>1) - 1
			if ret+updRange < end {
				end = ret + updRange
			}
			for i := start; i < end; i++ {
				if initTbl[i] != 0 {
					updateTable(initTbl, maxV, i, 1)
				}
			}
		}
		updateTable(dynTbl, maxV, ret, int16(step))
		if dynTbl[ret] == step*3 {
			if *thresh > step {
				*thresh -= step
			} else {
				*thresh = 1
			}
		}
		return ret, nil
	}

	for {
		bitSize := bitThresh1[bitPos] + bitThresh2[bitPos]
		bitVal := rd.decode(bitSize + 1)
		if bitVal == bitSize {
			break
		}
		bit := bitVal < bitThresh1[bitPos]
		if bit {
			if err := rd.scale(0, bitThresh1[bitPos], bitSize+1); err != nil {
				return err
			}
			bitThresh1[bitPos] += 40
		} else {
			if err := rd.scale(bitThresh1[bitPos], bitSize, bitSize+1); err != nil {
				return err
			}
			bitThresh2[bitPos] += 40
		}
		if bitSize >= 6000 {
			bitThresh1[bitPos] >>= 1
			if bitThresh1[bitPos] == 0 {
				bitThresh1[bitPos] = 1
			}
			bitThresh2[bitPos] >>= 1
			if bitThresh2[bitPos] == 0 {
				bitThresh2[bitPos] = 1
			}
		}
		if bit {
			bitPos = (bitPos << 1) & 2
			sym, err := twoStep(litInit, litDyn, &litThresh, 1000, 1, 8)
			if err != nil {
				return err
			}
			if err := out.WriteByte(byte(sym)); err != nil {
				return err
			}
		} else {
			bitPos = ((bitPos << 1) & 2) | 1
			for uint64(out.Offset()) > (uint64(1)<<distIdx) && distIdx < 15 {
				distIdx++
				updateTable(distCodes, 6000, uint16(distIdx), 24)
			}
			dTot := distCodes[len(distCodes)-1]
			dVal := rd.decode(dTot)
			dBits, dLow := decodeSym(distCodes, dVal)
			if err := rd.scale(dLow, dLow+distCodes[dBits], dTot); err != nil {
				return err
			}
			updateTable(distCodes, 6000, dBits, 24)
			dist := uint32(dBits)
			if dBits >= 2 {
				minRange := uint16(1 << (dBits - 1))
				rng := minRange
				if distIdx == uint32(dBits) {
					off := out.Offset()
					if off > 31200 {
						off = 31200
					}
					rng = uint16(off) - minRange
				}
				d := rd.decode(rng)
				if err := rd.scale(d, d+1, rng); err != nil {
					return err
				}
				dist = uint32(d) + uint32(minRange)
			}
			dist++
			c16, err := twoStep(cntInit, cntDyn, &cntThresh, 6000, 8, 4)
			if err != nil {
				return err
			}
			cnt := uint32(c16)
			if cnt == 15 {
				cnt = 783
			} else if cnt >= 16 {
				v := rd.decode(16)
				if err := rd.scale(v, v+1, 16); err != nil {
					return err
				}
				cnt = ((cnt - 16) << 4) + uint32(v) + 15
			}
			cnt += 3
			if err := out.Copy(int(dist), int(cnt)); err != nil {
				return err
			}
		}
	}
	if !out.EOF() {
		return cruncher.ErrDecompress
	}
	return nil
}

func decompressHSC(dst []byte, in *cruncher.ForwardInput) error {
	type hscModel struct {
		context        [4]uint8
		hashPointer    uint16
		expiryPrevious uint16
		expiryNext     uint16
		frequencyTotal uint16
		escapeFreq     uint16
		contextLength  uint8
		charCount      uint8
		refreshCounter uint8
	}
	type hscFreq struct {
		frequency uint16
		next      uint16
		character uint8
	}
	type hscHash struct {
		data   uint16
		random uint16
	}

	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}
	b0, err := in.ReadByte()
	if err != nil {
		return err
	}
	b1, err := in.ReadByte()
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)
	rd := newRangeDecoder(func() (uint32, error) { return br.ReadBits8(1) }, (uint16(b0)<<8)|uint16(b1))

	maxCtxLen := uint8(4)
	dropCount := int16(2500)
	ctxSearchLen := int16(0)

	models := make([]hscModel, 10000)
	for i := 0; i < 10000; i++ {
		models[i].expiryPrevious = uint16(i - 1)
		models[i].expiryNext = uint16(i + 1)
		models[i].contextLength = 0xff
	}

	var curCtx [4]uint8
	firstExpiry := uint16(0)
	lastExpiry := uint16(9999)
	freeBlockPtr := uint16(10000)
	releaseBlock := uint16(0)

	freqs := make([]hscFreq, 32760)
	for i := 0; i < 32760; i++ {
		if i >= 10000 && i < 32759 {
			freqs[i].next = uint16(i + 1)
		} else {
			freqs[i].next = 0xffff
		}
	}

	hashes := make([]hscHash, 0x4000)
	j := int32(10)
	for i := 0; i < 0x4000; i++ {
		hashes[i].data = 0xffff
		intPart := j / 127773
		fracPart := j % 127773
		tmp := 16807*fracPart - 2836*intPart
		if tmp < 0 {
			j = tmp + 0x7fffffff
		} else {
			j = tmp
		}
		hashes[i].random = uint16(j & 0x3fff)
	}

	var hashStack [5]uint16
	var charMask [256]bool
	var charMaskStack [256]uint8
	charMaskSP := int16(0)

	initEscChar := [5]uint8{16, 15, 15, 15, 15}
	var escCharCtr uint8

	var stackPtr uint16
	var ctxPtr [5]uint16
	var freqArrIdx [5]uint16

	findNext := func() (uint16, error) {
		for i := int32(ctxSearchLen) - 1; i >= 0; i-- {
			lb := 0
			for j := hashes[hashStack[i]].data; j != 0xffff; j = models[j].hashPointer {
				if lb >= 0x8000 || int(j) >= len(models) {
					return 0, cruncher.ErrDecompress
				}
				lb++
				if int32(models[j].contextLength) == i {
					match := true
					for k := int32(0); k < i; k++ {
						if curCtx[k] != models[j].context[k] {
							match = false
							break
						}
					}
					if match {
						ctxSearchLen = int16(i)
						return j, nil
					}
				}
			}
		}
		return 0xffff, nil
	}

	hashBlock := func(blk [4]uint8, length uint8) uint16 {
		var ret uint16
		for i := uint8(0); i < length; i++ {
			ret = hashes[(uint16(blk[i])+ret)&0x3fff].random
		}
		return ret
	}

	for {
		for i := 0; i < 4; i++ {
			hashStack[i+1] = hashes[(uint16(curCtx[i])+hashStack[i])&0x3fff].random
		}
		stackPtr = 0
		for charMaskSP > 0 {
			charMaskSP--
			charMask[charMaskStack[charMaskSP]] = false
		}
		ctxSearchLen = 5
		index, err := findNext()
		if err != nil {
			return err
		}

		var minLen uint8
		if index != 0xffff {
			minLen = models[index].contextLength + 1
		}
		var ch uint16

		for {
			if index == 0xffff {
				sz := uint16(257 - int(charMaskSP))
				val := rd.decode(sz)
				var i uint16
				for ch = 0; ch < 256; ch++ {
					if charMask[ch] {
						continue
					}
					if i >= val {
						break
					}
					i++
				}
				if err := rd.scale(i, i+1, sz); err != nil {
					return err
				}
				break
			}

			getEscFreq := func(val, idx uint16) uint16 {
				m := &models[idx]
				if m.frequencyTotal == 1 {
					if initEscChar[m.contextLength] >= 16 {
						return 2
					}
					return 1
				}
				if m.charCount == 0xff {
					return 1
				}
				tmp := uint16(m.charCount)*2 + 2
				if m.charCount != 0 && tmp >= m.frequencyTotal {
					val = uint16(int32(val) * int32(tmp) / int32(m.frequencyTotal))
					if uint16(m.charCount)+1 == m.frequencyTotal {
						val += tmp >> 2
					}
				}
				if val == 0 {
					val = 1
				}
				return val
			}

			var freq, escapeFreq, curFreq, freqTot int16
			decodeCf := func(shift uint16, cmCond bool) (uint16, error) {
				freq <<= shift
				val := rd.decode(uint16(freq+escapeFreq)) >> shift
				lb := 0
				i := index
				for i != 0xffff {
					if lb >= 0x8000 || int(i) >= len(freqs) {
						return 0, cruncher.ErrDecompress
					}
					lb++
					f := &freqs[i]
					if cmCond || !charMask[f.character] {
						if uint16(freqTot)+f.frequency <= val {
							freqTot += int16(f.frequency)
						} else {
							curFreq = int16(f.frequency << shift)
							break
						}
					}
					i = f.next
				}
				freqTot <<= shift
				return i, nil
			}

			decodeCh := func(chPos, insertPos uint16, cmCond bool) (bool, error) {
				if chPos == 0xffff {
					if err := rd.scale(uint16(freq), uint16(freq+escapeFreq), uint16(freq+escapeFreq)); err != nil {
						return false, err
					}
					if models[index].frequencyTotal == 1 && initEscChar[models[index].contextLength] < 32 {
						initEscChar[models[index].contextLength]++
					}
					var prevI uint16
					lb := 0
					for i := index; i != 0xffff; i = freqs[i].next {
						if lb >= 0x8000 || int(i) >= len(freqs) {
							return false, cruncher.ErrDecompress
						}
						lb++
						prevI = i
						f := &freqs[i]
						if cmCond || !charMask[f.character] {
							if charMaskSP == 256 {
								return false, cruncher.ErrDecompress
							}
							charMaskStack[charMaskSP] = f.character
							charMaskSP++
							charMask[f.character] = true
						}
					}
					ctxPtr[insertPos] = index | 0x8000
					freqArrIdx[insertPos] = prevI
					ch = 256
					return true, nil
				}
				if err := rd.scale(uint16(freqTot), uint16(freqTot+curFreq), uint16(freq+escapeFreq)); err != nil {
					return false, err
				}
				if models[index].frequencyTotal == 1 && initEscChar[models[index].contextLength] > 0 {
					initEscChar[models[index].contextLength]--
				}
				ctxPtr[insertPos] = index
				freqArrIdx[insertPos] = chPos
				ch = uint16(freqs[chPos].character)
				return false, nil
			}

			if charMaskSP != 0 {
				lb := 0
				for i := index; i != 0xffff; i = freqs[i].next {
					if lb >= 0x8000 || int(i) >= len(freqs) {
						return cruncher.ErrDecompress
					}
					lb++
					f := &freqs[i]
					if !charMask[f.character] {
						freq += int16(f.frequency)
						if f.frequency < 3 {
							escapeFreq++
						}
					}
				}
				escapeFreq = int16(getEscFreq(uint16(escapeFreq), index))
				chPos, err := decodeCf(0, false)
				if err != nil {
					return err
				}
				if stackPtr == 5 {
					return cruncher.ErrDecompress
				}
				escaped, err := decodeCh(chPos, stackPtr, false)
				if err != nil {
					return err
				}
				if !escaped {
					if escCharCtr == 10 {
						return cruncher.ErrDecompress
					}
					escCharCtr++
				}
				stackPtr++
			} else {
				freq = int16(models[index].frequencyTotal)
				escapeFreq = int16(getEscFreq(models[index].escapeFreq, index))
				var shift uint16
				if escCharCtr >= 5 {
					if freq < 5 && escCharCtr == 10 {
						shift = 2
					} else {
						shift = 1
					}
				}
				chPos, err := decodeCf(shift, true)
				if err != nil {
					return err
				}
				stackPtr = 1
				escaped, err := decodeCh(chPos, 0, true)
				if err != nil {
					return err
				}
				if escaped {
					escCharCtr = 0
				} else if escCharCtr < 10 {
					escCharCtr++
				}
			}

			if ch != 256 {
				if index != firstExpiry {
					m := &models[index]
					if index == lastExpiry {
						lastExpiry = m.expiryPrevious
					} else {
						models[m.expiryNext].expiryPrevious = m.expiryPrevious
						models[m.expiryPrevious].expiryNext = m.expiryNext
					}
					models[firstExpiry].expiryPrevious = index
					m.expiryNext = firstExpiry
					firstExpiry = index
				}
				break
			}

			index, err = findNext()
			if err != nil {
				return err
			}
		}

		if ch == 256 {
			break
		}

		for stackPtr > 0 {
			stackPtr--
			fIdx := freqArrIdx[stackPtr]
			ptr := ctxPtr[stackPtr]
			m := &models[ptr&0x7fff]
			if (ptr & 0x8000) != 0 {
				if freeBlockPtr == 0xffff {
					for {
						lb := 0
						for {
							if releaseBlock != 9999 {
								releaseBlock++
							} else {
								releaseBlock = 0
							}
							if lb >= 0x8000 {
								return cruncher.ErrDecompress
							}
							lb++
							if freqs[releaseBlock].next != 0xffff {
								break
							}
						}
						conflict := false
						for i := uint16(0); i <= stackPtr; i++ {
							if (ctxPtr[i] & 0x7fff) == releaseBlock {
								conflict = true
								break
							}
						}
						if !conflict {
							break
						}
					}
					fRB := &freqs[releaseBlock]
					mRB := &models[releaseBlock]
					minF := fRB.frequency
					lb := 0
					for i := fRB.next; i != 0xffff; i = freqs[i].next {
						if lb >= 0x8000 || int(i) >= len(freqs) {
							return cruncher.ErrDecompress
						}
						lb++
						if freqs[i].frequency < minF {
							minF = freqs[i].frequency
						}
					}
					minF++
					stopProc := false
					if fRB.frequency < minF {
						i := fRB.next
						lb = 0
						for freqs[i].frequency < minF && freqs[i].next != 0xffff {
							if lb >= 0x8000 {
								return cruncher.ErrDecompress
							}
							lb++
							i = freqs[i].next
						}
						fI := &freqs[i]
						fRB.frequency = fI.frequency
						fRB.character = fI.character
						nxt := fI.next
						fI.next = freeBlockPtr
						freeBlockPtr = fRB.next
						fRB.next = nxt
						if nxt == 0xffff {
							mRB.charCount = 0
							mRB.frequencyTotal = fRB.frequency
							if fRB.frequency < 3 {
								mRB.escapeFreq = 1
							} else {
								mRB.escapeFreq = 0
							}
							stopProc = true
						}
					}
					if !stopProc {
						mRB.charCount = 0
						fRB.frequency /= minF
						mRB.frequencyTotal = fRB.frequency
						if fRB.frequency < 3 {
							mRB.escapeFreq = 1
						} else {
							mRB.escapeFreq = 0
						}
						prevJ := releaseBlock
						lb = 0
						for i := fRB.next; i != 0xffff; i = freqs[prevJ].next {
							if lb >= 0x8000 || int(i) >= len(freqs) {
								return cruncher.ErrDecompress
							}
							lb++
							if freqs[i].frequency < minF {
								freqs[prevJ].next = freqs[i].next
								freqs[i].next = freeBlockPtr
								freeBlockPtr = i
							} else {
								mRB.charCount++
								freqs[i].frequency /= minF
								t := freqs[i].frequency
								if t < 3 {
									mRB.escapeFreq++
								}
								mRB.frequencyTotal += t
								prevJ = i
							}
						}
					}
				}
				if int(fIdx) >= len(freqs) || int(freeBlockPtr) >= len(freqs) {
					return cruncher.ErrDecompress
				}
				freqs[fIdx].next = freeBlockPtr
				fIdx = freeBlockPtr
				freeBlockPtr = freqs[freeBlockPtr].next
				freqs[fIdx] = hscFreq{
					frequency: 1,
					next:      0xffff,
					character: uint8(ch),
				}
				m.escapeFreq++
				m.charCount++
			} else {
				freqs[fIdx].frequency++
				if freqs[fIdx].frequency == 3 {
					m.escapeFreq--
				}
			}
			m.frequencyTotal++
			if int(m.frequencyTotal)/(int(m.charCount)+1) > int(freqs[fIdx].frequency)*2 {
				m.refreshCounter--
			} else if m.refreshCounter < 4 {
				m.refreshCounter++
			}
			if m.refreshCounter == 0 || m.frequencyTotal >= 8000 {
				m.refreshCounter++
				m.escapeFreq = 0
				m.frequencyTotal = 0
				lb := 0
				for i := ptr & 0x7fff; i != 0xffff; i = freqs[i].next {
					if lb >= 0x8000 || int(i) >= len(freqs) {
						return cruncher.ErrDecompress
					}
					lb++
					if freqs[i].frequency > 1 {
						freqs[i].frequency >>= 1
						t := freqs[i].frequency
						m.frequencyTotal += t
						if t < 3 {
							m.escapeFreq++
						}
					} else {
						m.escapeFreq++
						m.frequencyTotal++
					}
				}
			}
		}

		maxL := maxCtxLen + 1
		for maxL > minLen {
			maxL--
			le := lastExpiry
			m := &models[le]
			f := &freqs[le]
			lastExpiry = m.expiryPrevious

			models[firstExpiry].expiryPrevious = le
			m.expiryNext = firstExpiry
			firstExpiry = le
			if m.contextLength != 0xff {
				if m.contextLength == 4 {
					dropCount--
					if dropCount == 0 {
						maxCtxLen = 3
					}
				}
				h := hashBlock(m.context, m.contextLength)
				if hashes[h].data == le {
					hashes[h].data = m.hashPointer
				} else {
					i := hashes[h].data
					lb := 0
					for le != models[i].hashPointer {
						if lb >= 0x8000 || int(i) >= len(models) {
							return cruncher.ErrDecompress
						}
						lb++
						i = models[i].hashPointer
					}
					models[i].hashPointer = m.hashPointer
				}
				if f.next != 0xffff {
					i := f.next
					lb := 0
					for freqs[i].next != 0xffff {
						if lb >= 0x8000 || int(i) >= len(freqs) {
							return cruncher.ErrDecompress
						}
						lb++
						i = freqs[i].next
					}
					freqs[i].next = freeBlockPtr
					freeBlockPtr = f.next
				}
			}
			f.next = 0xffff
			f.frequency = 1
			f.character = uint8(ch)
			m.escapeFreq = 1
			m.frequencyTotal = 1
			m.contextLength = maxL
			m.charCount = 0
			m.refreshCounter = 4
			m.context = curCtx
			hv := hashBlock(curCtx, maxL)
			m.hashPointer = hashes[hv].data
			hashes[hv].data = le
		}

		if err := out.WriteByte(uint8(ch)); err != nil {
			return err
		}
		curCtx[3] = curCtx[2]
		curCtx[2] = curCtx[1]
		curCtx[1] = curCtx[0]
		curCtx[0] = uint8(ch)
	}

	if !out.EOF() {
		return cruncher.ErrDecompress
	}
	return nil
}

// --- SHR3 / SHRI ---

type shrxState struct {
	vlen  uint32
	vnext uint32
	shift uint32
	ar    [999]uint32
}

func decSHRX(fourcc string, chunk, dst, prev []byte, state *any, _ int) error {
	if len(chunk) < 6 {
		return cruncher.ErrDecompress
	}
	ver := chunk[0]
	if ver == 0 || ver > 2 {
		return cruncher.ErrDecompress
	}
	isSHR3 := fourcc == "SHR3"

	var startOff int
	if !isSHR3 {
		var rawSize uint32
		if (chunk[2] & 0x80) != 0 {
			rawSize = ^binary.BigEndian.Uint32(chunk[2:6]) + 1
			startOff = 6
		} else {
			rawSize = uint32(binary.BigEndian.Uint16(chunk[2:4]))
			startOff = 4
		}
		if int(rawSize) != len(dst) {
			return cruncher.ErrDecompress
		}
	} else {
		startOff = 1
	}

	var st *shrxState
	if *state == nil {
		if ver == 2 {
			return cruncher.ErrDecompress
		}
		st = &shrxState{}
		*state = st
	} else {
		var ok bool
		st, ok = (*state).(*shrxState)
		if !ok {
			return cruncher.ErrDecompress
		}
	}

	in, err := cruncher.NewForwardInput(chunk, startOff, len(chunk), 0)
	if err != nil {
		return err
	}
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}

	var ar [999]uint32
	resum := func() {
		for i := 498; i > 0; i-- {
			ar[i] = ar[i*2] + ar[i*2+1]
		}
	}
	initAr := func() {
		for i := 0; i < 499; i++ {
			ar[i] = 0
		}
		for i := 0; i < 256; i++ {
			if i < 32 || i > 126 {
				ar[i+499] = 1
			} else {
				ar[i+499] = 3
			}
		}
		for i := 256 + 499; i < 999; i++ {
			ar[i] = 0
		}
		resum()
	}
	update := func(updIdx, inc uint32) {
		if updIdx >= 499 {
			return
		}
		updIdx += 499
		for updIdx > 0 {
			ar[updIdx] += inc
			updIdx >>= 1
		}
		if ar[1] >= 0x2000 {
			for i := 499; i < 998; i++ {
				if ar[i] != 0 {
					ar[i] = (ar[i] >> 1) + 1
				}
			}
			resum()
		}
	}
	scale := func(a, b, mult uint32) (uint32, error) {
		if b == 0 {
			return 0, cruncher.ErrDecompress
		}
		var tmp, tmp2 uint32
		if isSHR3 {
			tmp = 0x10000 / b
			tmp2 = ((0x10000 % b) << 16) / b
		} else {
			tmp = (a << 16) / b
			tmp2 = (((a << 16) % b) << 16) / b
		}
		return (((mult & 0xffff) * tmp) >> 16) + (((mult >> 16) * tmp2) >> 16) + (mult>>16)*tmp, nil
	}

	var vlen, vnext, stream, shift uint32
	updates1 := [6]uint32{358, 359, 386, 387, 414, 415}
	updates2 := [4]uint32{442, 456, 470, 484}

	upgrade := func() {
		if vnext >= 65532 {
			vnext = ^uint32(0)
		} else if vlen == 0 {
			vnext = 1
		} else {
			vval := vnext - 1
			if vval < 48 {
				update(vval+256, 1)
			}
			var bits uint32
			cmp := uint32(4)
			for vval >= cmp {
				vval -= cmp
				cmp <<= 1
				bits++
			}
			if bits >= 14 {
				vnext = ^uint32(0)
			} else {
				if vval == 0 {
					if bits < 7 {
						for i := uint32(304); i <= 307; i++ {
							update((bits<<2)+i, 1)
						}
					}
					if bits < 13 {
						for i := uint32(332); i <= 333; i++ {
							update((bits<<1)+i, 1)
						}
					}
					for _, u := range updates1 {
						update((bits<<1)+u, 1)
					}
					for _, u := range updates2 {
						update(bits+u, 1)
					}
				}
				if vnext < 49 {
					vnext++
				} else if vnext == 49 {
					vnext = 61
				} else {
					vnext = (vnext << 1) + 3
				}
			}
		}
	}

	refill := func() error {
		for shift < 0x1000000 {
			b, err := in.ReadByte()
			if err != nil {
				return err
			}
			stream = (stream << 8) | uint32(b)
			shift <<= 8
		}
		return nil
	}

	getSymbol := func() (uint32, error) {
		if (shift >> 16) == 0 {
			return 0, cruncher.ErrDecompress
		}
		vval := (stream / (shift >> 16)) & 0xffff
		thresh := (ar[1] * vval) >> 16
		arIdx := uint32(1)
		var res uint32
		for {
			arIdx <<= 1
			tmp := ar[arIdx] + res
			if thresh >= tmp {
				res = tmp
				arIdx++
			}
			if arIdx >= 499 {
				break
			}
		}
		var rawVal, newVal uint32
		var err error
		if isSHR3 {
			rawVal, err = scale(0, ar[1], shift)
			if err != nil {
				return 0, err
			}
			newVal = rawVal * res
		} else {
			newVal, err = scale(res, ar[1], shift)
			if err != nil {
				return 0, err
			}
		}
		if newVal > stream {
			for newVal > stream {
				arIdx--
				if arIdx < 499 {
					arIdx += 499
				}
				res -= ar[arIdx]
				if isSHR3 {
					newVal = rawVal * res
				} else {
					newVal, err = scale(res, ar[1], shift)
					if err != nil {
						return 0, err
					}
				}
			}
		} else {
			res += ar[arIdx]
			for res < ar[1] {
				var cmp uint32
				if isSHR3 {
					cmp = rawVal * res
				} else {
					cmp, err = scale(res, ar[1], shift)
					if err != nil {
						return 0, err
					}
				}
				if stream < cmp {
					break
				}
				arIdx++
				if arIdx >= 998 {
					arIdx -= 499
				}
				res += ar[arIdx]
				newVal = cmp
			}
		}
		stream -= newVal
		if isSHR3 {
			shift = rawVal * ar[arIdx]
		} else {
			shift, err = scale(ar[arIdx], ar[1], shift)
			if err != nil {
				return 0, err
			}
		}
		add := (ar[1] >> 10) + 3
		arIdx -= 499
		update(arIdx, add)
		if err := refill(); err != nil {
			return 0, err
		}
		return arIdx, nil
	}

	getCode := func(size uint32) (uint32, error) {
		var ret uint32
		for size > 0 {
			size--
			ret <<= 1
			shift >>= 1
			if stream >= shift {
				ret++
				stream -= shift
			}
			if err := refill(); err != nil {
				return 0, err
			}
		}
		return ret, nil
	}

	if ver == 1 {
		initAr()
		update(498, 1)
		shift = 0x80000000
	} else {
		vlen = st.vlen
		vnext = st.vnext
		shift = st.shift
		ar = st.ar
	}

	stream, err = in.ReadBE32()
	if err != nil {
		return err
	}

	distAdd := func(i uint32) uint32 {
		return ((uint32(1) << (i + 2)) - 1) &^ 0x3
	}

	for !out.EOF() {
		for vlen >= vnext {
			upgrade()
		}
		code, err := getSymbol()
		if err != nil {
			return err
		}
		if code < 256 {
			if err := out.WriteByte(byte(code)); err != nil {
				return err
			}
			vlen++
		} else {
			var cnt, dist uint32
			switch {
			case code < 304:
				cnt = 2
				dist = code - 255
			case code < 332:
				tmp := code - 304
				ex, err := getCode(tmp >> 2)
				if err != nil {
					return err
				}
				dist = ((ex << 2) | (tmp & 3)) + distAdd(tmp>>2) + 1
				cnt = 3
			case code < 358:
				tmp := code - 332
				ex, err := getCode((tmp >> 1) + 1)
				if err != nil {
					return err
				}
				dist = ((ex << 1) | (tmp & 1)) + distAdd(tmp>>1) + 1
				cnt = 4
			case code < 386:
				tmp := code - 358
				ex, err := getCode((tmp >> 1) + 1)
				if err != nil {
					return err
				}
				dist = ((ex << 1) | (tmp & 1)) + distAdd(tmp>>1) + 1
				cnt = 5
			case code < 414:
				tmp := code - 386
				ex, err := getCode((tmp >> 1) + 1)
				if err != nil {
					return err
				}
				dist = ((ex << 1) | (tmp & 1)) + distAdd(tmp>>1) + 1
				cnt = 6
			case code < 442:
				tmp := code - 414
				ex, err := getCode((tmp >> 1) + 1)
				if err != nil {
					return err
				}
				dist = ((ex << 1) | (tmp & 1)) + distAdd(tmp>>1) + 1
				cnt = 7
			case code < 498:
				tmp := code - 442
				d := tmp / 14
				m := tmp % 14
				exC, err := getCode(d + 2)
				if err != nil {
					return err
				}
				exD, err := getCode(m + 2)
				if err != nil {
					return err
				}
				cnt = exC + distAdd(d) + 8
				dist = exD + distAdd(m) + 1
			default:
				cnt, err = getCode(16)
				if err != nil {
					return err
				}
				dist, err = getCode(16)
				if err != nil {
					return err
				}
			}
			vlen += cnt
			if cnt == 0 {
				return cruncher.ErrDecompress
			}
			if err := out.CopyPrev(int(dist), int(cnt), prev); err != nil {
				return err
			}
		}
	}

	st.vlen = vlen
	st.vnext = vnext
	st.shift = shift
	st.ar = ar
	return nil
}
