package hpack

import (
	"fmt"
)

// LZA parameters from HPACK Level 1 (ARCHIVE_TYPE 3 / LZA' release).
const (
	lzaWindowSize     = 32768
	lzaWindowMask     = lzaWindowSize - 1
	lzaMatchThreshold = 5
	lzaEscape         = 256
	lzaNumLiterals    = 257 // 0..255 bytes + 256 LZSS escape
	lzaNumLengths     = 60  // 64 - 4
	lzaNumHighPos     = 256
	lzaNumLowPos      = 128
	lzaMaxFreq        = 16383
	lzaScaleRange     = 40000
	lzaPoolSize       = 6000
	lzaOrder1Inc      = 10
	lzaChecksumLen    = 4
)

var (
	lzaChecksumText = [lzaChecksumLen]byte{' ', 't', 'h', 'e'}
	lzaChecksumBin  = [lzaChecksumLen]byte{0, 0, 0, 0}
)

// order0Model implements an adaptive order-0 arithmetic frequency table
// matching HPACK's model2 (length), model3 (high position), and model4 (low position).
type order0Model struct {
	numSyms  int
	symToIdx [256]int
	idxToSym [257]int
	cumFreq  [257]int
	freq     [257]int
}

func (m *order0Model) reset(numSyms int) {
	m.numSyms = numSyms
	for i := 0; i < numSyms; i++ {
		m.symToIdx[i] = i + 1
		m.idxToSym[i+1] = i
	}
	for i := 0; i <= numSyms; i++ {
		m.freq[i] = 1
		m.cumFreq[i] = numSyms - i
	}
	m.freq[0] = 0
}

func (m *order0Model) update(symIdx, scale int) {
	if m.cumFreq[0] > lzaMaxFreq-scale {
		cum := 0
		for i := m.numSyms; i >= 0; i-- {
			m.freq[i] = (m.freq[i] + 1) / 2
			m.cumFreq[i] = cum
			cum += m.freq[i]
		}
	}
	i := symIdx
	for i > 0 && m.freq[i] == m.freq[i-1] {
		i--
	}
	if i < symIdx {
		chI := m.idxToSym[i]
		chSym := m.idxToSym[symIdx]
		m.idxToSym[i] = chSym
		m.idxToSym[symIdx] = chI
		m.symToIdx[chI] = symIdx
		m.symToIdx[chSym] = i
	}
	m.freq[i] += scale
	for i > 0 {
		i--
		m.cumFreq[i] += scale
	}
}

// order1Node stores a single node in HPACK's order-1 context list pool.
// Each active context has:
//   - a header node (freq == 0, prev == context symbol, next == escape node, ctxLink == tail node)
//   - an escape node (freq > 0, prev == header node, next == first child or -1, ctxLink == header node)
//   - 1+ symbol nodes (freq > 0, prev == previous node in context, next == next child or -1, ctxLink == header node)
type order1Node struct {
	cumFreq int
	freq    int
	next    int
	prev    int
}

type lruNode struct {
	prev int
	next int
}

// order1Model implements HPACK's adaptive order-1 / order-0 literal model
// with a 6000-node LRU-evicted context pool.
type order1Model struct {
	// Order-0 fallback table (symbols 0..256).
	symToIdx [lzaNumLiterals]int
	idxToSym [lzaNumLiterals + 1]int
	cumFreq0 [lzaNumLiterals + 1]int
	freq0    [lzaNumLiterals + 1]int

	// Order-1 context heads indexed by previous symbol (0..256).
	ctxHead [lzaNumLiterals]int
	prevSym uint16
	currSym uint16

	// Fixed-size node pool.
	nodes   [lzaPoolSize]order1Node
	nodeSym [lzaPoolSize]uint16
	ctxLink [lzaPoolSize]int
	lru     [lzaPoolSize]lruNode

	// Pool / LRU management state.
	poolFull  bool
	lruEmpty  bool
	poolNext  int
	lruMRU    int
	lruLRU    int
	freeCount int
	freeEsc   int
	freeHdr   int
}

func (m *order1Model) reset() {
	for i := 0; i < lzaNumLiterals; i++ {
		m.symToIdx[i] = i + 1
		m.idxToSym[i+1] = i
		m.ctxHead[i] = -1
	}
	for i := 0; i <= lzaNumLiterals; i++ {
		m.freq0[i] = 1
		m.cumFreq0[i] = lzaNumLiterals - i
	}
	m.freq0[0] = 0
	m.prevSym = 0
	m.currSym = 0
	m.poolFull = false
	m.lruEmpty = true
	m.poolNext = 0
	m.lruMRU = 0
	m.lruLRU = 0
	m.freeCount = 0
	m.freeEsc = 0
	m.freeHdr = 0
}

func (m *order1Model) touchLRU(node int, existing bool) {
	if !existing && !m.poolFull {
		if m.lruEmpty {
			m.lruMRU = node
			m.lruEmpty = false
			m.lruLRU = node
			m.poolNext++
		} else {
			m.lru[m.lruMRU].next = m.poolNext
			m.lru[m.poolNext].prev = m.lruMRU
			m.lruMRU = m.poolNext
			if m.poolNext == lzaPoolSize-1 {
				m.poolFull = true
			} else {
				m.poolNext++
			}
		}
		return
	}
	if node == m.lruMRU {
		return
	}
	nxt := m.lru[node].next
	if node == m.lruLRU {
		m.lruLRU = nxt
	} else {
		prv := m.lru[node].prev
		m.lru[nxt].prev = prv
		m.lru[prv].next = nxt
	}
	m.lru[node].prev = m.lruMRU
	m.lru[m.lruMRU].next = node
	m.lruMRU = node
}

func (m *order1Model) evictLRU(reinsertMRU bool) int {
	victim := m.lruLRU
	m.lruLRU = m.lru[victim].next
	if reinsertMRU {
		m.lru[victim].prev = m.lruMRU
		m.lru[m.lruMRU].next = victim
		m.lruMRU = victim
	}

	parent := m.nodes[victim].prev
	if m.nodes[victim].next == -1 {
		m.nodes[parent].next = -1
		m.ctxLink[m.ctxLink[victim]] = parent
		m.freeEsc = parent
		m.freeHdr = m.nodes[parent].prev
		if m.nodes[m.freeHdr].freq == 0 {
			m.freeCount = 2
			m.ctxHead[m.nodes[m.freeHdr].prev] = -1
		}
	} else {
		child := m.nodes[victim].next
		m.nodes[parent].next = child
		m.nodes[child].prev = parent
	}

	cum := m.nodes[victim].cumFreq
	for m.nodes[parent].freq != 0 {
		m.nodes[parent].cumFreq = cum
		cum += m.nodes[parent].freq
		parent = m.nodes[parent].prev
	}
	m.nodes[parent].cumFreq = cum
	return victim
}

func (m *order1Model) allocNode(forSymbol bool) int {
	var node int
	if m.poolFull {
		if m.freeCount == 0 {
			node = m.evictLRU(forSymbol)
		} else {
			if m.freeCount == 2 {
				node = m.freeHdr
			} else {
				node = m.freeEsc
			}
			if forSymbol {
				m.lru[node].prev = m.lruMRU
				m.lru[m.lruMRU].next = node
				m.lruMRU = node
			}
			m.freeCount--
		}
	} else {
		node = m.poolNext
		if !forSymbol {
			if m.poolNext == lzaPoolSize-1 {
				m.poolFull = true
			} else {
				m.poolNext++
			}
		}
	}
	return node
}

func (m *order1Model) updateOrder0(symIdx int) {
	if m.cumFreq0[0] > lzaMaxFreq-lzaOrder1Inc {
		cum := 0
		for i := lzaNumLiterals; i >= 0; i-- {
			m.freq0[i] = (m.freq0[i] + 1) >> 1
			m.cumFreq0[i] = cum
			cum += m.freq0[i]
		}
	}
	i := symIdx
	for i > 0 && m.freq0[i] == m.freq0[i-1] {
		i--
	}
	if i < symIdx {
		chI := m.idxToSym[i]
		chSym := m.idxToSym[symIdx]
		m.idxToSym[i] = chSym
		m.idxToSym[symIdx] = chI
		m.symToIdx[chI] = symIdx
		m.symToIdx[chSym] = i
	}
	m.freq0[i] += lzaOrder1Inc
	for i > 0 {
		i--
		m.cumFreq0[i] += lzaOrder1Inc
	}
}

func (m *order1Model) bumpOrder1(node int) {
	hdr := m.ctxLink[node]
	if m.nodes[hdr].cumFreq > lzaMaxFreq-lzaOrder1Inc {
		cur := m.ctxLink[hdr]
		cum := 0
		for cur != hdr {
			m.nodes[cur].freq = (m.nodes[cur].freq + 1) >> 1
			m.nodes[cur].cumFreq = cum
			cum += m.nodes[cur].freq
			cur = m.nodes[cur].prev
		}
		m.nodes[cur].cumFreq = cum
	}
	m.nodes[node].freq += lzaOrder1Inc
	p := m.nodes[node].prev
	for p != hdr {
		m.nodes[p].cumFreq += lzaOrder1Inc
		p = m.nodes[p].prev
	}
	m.nodes[p].cumFreq += lzaOrder1Inc
}

func (m *order1Model) insertOrder1() {
	node := m.allocNode(true)
	m.touchLRU(node, false)

	hdr := m.ctxHead[m.prevSym]
	var tail int
	if hdr == -1 {
		hdr = m.allocNode(false)
		m.ctxHead[m.prevSym] = hdr
		m.nodes[hdr].prev = int(m.prevSym)
		m.nodes[hdr].cumFreq = lzaOrder1Inc
		m.nodes[hdr].freq = 0

		esc := m.allocNode(false)
		m.nodes[hdr].next = esc
		m.nodes[esc].prev = hdr
		m.nodes[esc].cumFreq = 0
		m.nodes[esc].freq = lzaOrder1Inc
		m.ctxLink[esc] = hdr
		tail = esc
	} else {
		tail = m.ctxLink[hdr]
	}

	m.ctxLink[hdr] = node
	m.nodes[tail].next = node
	m.nodeSym[node] = m.currSym
	m.nodes[node].prev = tail
	m.nodes[node].next = -1
	m.ctxLink[node] = hdr
	m.nodes[node].cumFreq = 0
	m.nodes[node].freq = lzaOrder1Inc

	if m.nodes[hdr].cumFreq > lzaMaxFreq-lzaOrder1Inc {
		cur := m.ctxLink[hdr]
		cum := 0
		for cur != hdr {
			m.nodes[cur].freq = (m.nodes[cur].freq + 1) >> 1
			m.nodes[cur].cumFreq = cum
			cum += m.nodes[cur].freq
			cur = m.nodes[cur].prev
		}
		m.nodes[cur].cumFreq = cum
	}
	for tail != hdr {
		m.nodes[tail].cumFreq += lzaOrder1Inc
		tail = m.nodes[tail].prev
	}
	m.nodes[tail].cumFreq += lzaOrder1Inc
	m.updateOrder0(m.symToIdx[m.currSym])
}

// lzaDecoder holds the persistent state for HPACK LZA decompression
// (independent per file in standard mode, shared across files in block mode).
type lzaDecoder struct {
	textBuf        [lzaWindowSize]byte
	bufIndex       int
	modelByteCount uint32
	windowSize     int
	isText         bool
	started        bool

	litModel     order1Model
	lengthModel  order0Model
	highPosModel order0Model
	lowPosModel  order0Model

	// Arithmetic range decoder state (reset per file stream).
	src      []byte
	pos      int
	value    uint16
	low      uint16
	high     uint16
	inBuf    byte
	bitsToGo int
}

func (d *lzaDecoder) startModels() {
	d.litModel.reset()
	d.highPosModel.reset(lzaNumHighPos >> d.windowSize)
	d.lowPosModel.reset(lzaNumLowPos)
	d.lengthModel.reset(lzaNumLengths)
	d.modelByteCount = 0
}

func (d *lzaDecoder) startStream(src []byte) error {
	if len(src) < 3 {
		return fmt.Errorf("hpack: LZA stream too short (%d bytes)", len(src))
	}
	d.src = src
	d.value = uint16(src[0])<<8 | uint16(src[1])
	d.inBuf = src[2]
	d.pos = 3
	d.bitsToGo = 8
	d.low = 0
	d.high = 0xFFFF
	return nil
}

func (d *lzaDecoder) discardBits() {
	for {
		if (d.high^d.low)&0x8000 == 0 {
			// MS bits match; shift out.
		} else if (d.low & ^d.high)&0x4000 != 0 {
			// Underflow danger; shift out 2nd MS bit.
			d.value ^= 0x4000
			d.low &= 0x3FFF
			d.high |= 0x4000
		} else {
			break
		}

		d.low <<= 1
		d.high = (d.high << 1) | 1

		if d.bitsToGo == 0 {
			if d.pos >= len(d.src) {
				if d.value&0x01 != 0 {
					d.inBuf = 0xFF
				} else {
					d.inBuf = 0
				}
			} else {
				d.inBuf = d.src[d.pos]
				d.pos++
			}
			d.bitsToGo = 8
		}
		d.value = (d.value << 1) | uint16(d.inBuf>>7)
		d.inBuf <<= 1
		d.bitsToGo--
	}
}

func (d *lzaDecoder) decodeOrder1() (int, error) {
	m := &d.litModel
	m.prevSym = m.currSym

	if hdr := m.ctxHead[m.prevSym]; hdr != -1 {
		total := uint32(m.nodes[hdr].cumFreq)
		if total == 0 {
			return 0, fmt.Errorf("hpack: corrupt LZA order-1 frequency table")
		}
		rng := uint32(d.high-d.low) + 1
		cum := int(((uint64(d.value-d.low)+1)*uint64(total) - 1) / uint64(rng))

		cur := m.nodes[hdr].next
		steps := 0
		for cur >= 0 && cur < lzaPoolSize && m.nodes[cur].cumFreq > cum {
			cur = m.nodes[cur].next
			steps++
			if steps > lzaPoolSize {
				return 0, fmt.Errorf("hpack: corrupt LZA order-1 context chain")
			}
		}
		if cur < 0 || cur >= lzaPoolSize {
			return 0, fmt.Errorf("hpack: LZA order-1 symbol out of range")
		}
		prevNode := m.nodes[cur].prev
		if prevNode < 0 || prevNode >= lzaPoolSize {
			return 0, fmt.Errorf("hpack: LZA order-1 parent out of range")
		}
		upper := uint64(m.nodes[prevNode].cumFreq)
		lower := uint64(m.nodes[cur].cumFreq)
		d.high = d.low + uint16((uint64(rng)*upper)/uint64(total)-1)
		d.low += uint16((uint64(rng) * lower) / uint64(total))

		d.discardBits()

		if m.nodes[prevNode].freq != 0 {
			sym := m.nodeSym[cur]
			m.currSym = sym
			m.bumpOrder1(cur)
			m.touchLRU(cur, true)
			return int(sym), nil
		}
		m.bumpOrder1(cur)
	}

	total0 := uint64(m.cumFreq0[0])
	if total0 == 0 {
		return 0, fmt.Errorf("hpack: corrupt LZA order-0 frequency table")
	}
	rng := uint64(d.high-d.low) + 1
	cum := int(((uint64(d.value-d.low)+1)*total0 - 1) / rng)

	symIdx := 1
	for symIdx <= lzaNumLiterals && m.cumFreq0[symIdx] > cum {
		symIdx++
	}
	if symIdx > lzaNumLiterals {
		return 0, fmt.Errorf("hpack: LZA order-0 symbol out of range")
	}

	d.high = d.low + uint16((rng*uint64(m.cumFreq0[symIdx-1]))/total0-1)
	d.low += uint16((rng * uint64(m.cumFreq0[symIdx])) / total0)
	d.discardBits()

	sym := m.idxToSym[symIdx]
	m.currSym = uint16(sym)
	m.insertOrder1()
	return sym, nil
}

func (d *lzaDecoder) decodeOrder0(m *order0Model) (int, error) {
	total := uint64(m.cumFreq[0])
	if total == 0 {
		return 0, fmt.Errorf("hpack: corrupt LZA model frequency table")
	}
	rng := uint64(d.high-d.low) + 1
	cum := int(((uint64(d.value-d.low)+1)*total - 1) / rng)

	symIdx := 1
	for symIdx <= m.numSyms && m.cumFreq[symIdx] > cum {
		symIdx++
	}
	if symIdx > m.numSyms {
		return 0, fmt.Errorf("hpack: LZA model symbol out of range")
	}

	d.high = d.low + uint16((rng*uint64(m.cumFreq[symIdx-1]))/total-1)
	d.low += uint16((rng * uint64(m.cumFreq[symIdx])) / total)
	d.discardBits()
	return symIdx, nil
}

func (d *lzaDecoder) decodeLength() (int, error) {
	idx, err := d.decodeOrder0(&d.lengthModel)
	if err != nil {
		return 0, err
	}
	val := d.lengthModel.idxToSym[idx]
	d.lengthModel.update(idx, 10)
	return val, nil
}

func (d *lzaDecoder) decodeHighPos() (int, error) {
	idx, err := d.decodeOrder0(&d.highPosModel)
	if err != nil {
		return 0, err
	}
	val := d.highPosModel.idxToSym[idx]
	scale := 2
	if d.modelByteCount >= 20000 {
		scale = 5
	}
	d.highPosModel.update(idx, scale)
	return val, nil
}

func (d *lzaDecoder) decodeLowPos() (int, error) {
	idx, err := d.decodeOrder0(&d.lowPosModel)
	if err != nil {
		return 0, err
	}
	val := d.lowPosModel.idxToSym[idx]
	if !d.isText {
		scale := 1
		if d.modelByteCount >= 30000 {
			scale = 10
		}
		d.lowPosModel.update(idx, scale)
	}
	return val, nil
}

// unpack decompresses a single HPACK LZA stream into origLen bytes and verifies
// the trailing 4-byte text/binary sentinel.
func (d *lzaDecoder) unpack(src []byte, origLen int, isText, blockMode bool) ([]byte, error) {
	totalBytes := origLen + lzaChecksumLen
	d.isText = isText

	if blockMode {
		d.windowSize = 0
	} else {
		switch {
		case totalBytes > 16384:
			d.windowSize = 0
		case totalBytes > 8192:
			d.windowSize = 1
		default:
			d.windowSize = 2
		}
	}

	if !d.started || !blockMode {
		d.startModels()
		d.bufIndex = 0
		d.textBuf = [lzaWindowSize]byte{}
		d.started = true
	} else {
		// In block mode HPACK resets only the low-position model between files
		// in case the stream switches between text and binary mode.
		d.lowPosModel.reset(lzaNumLowPos)
	}

	if err := d.startStream(src); err != nil {
		return nil, err
	}

	out := make([]byte, origLen)
	var checkSum [lzaChecksumLen]byte
	for i := range checkSum {
		checkSum[i] = 0xFF
	}

	emitted := 0
	for emitted < totalBytes {
		ch, err := d.decodeOrder1()
		if err != nil {
			return nil, err
		}
		if ch != lzaEscape {
			b := byte(ch)
			if emitted < origLen {
				out[emitted] = b
			} else {
				checkSum[emitted-origLen] = b
			}
			emitted++
			d.textBuf[d.bufIndex] = b
			d.bufIndex = (d.bufIndex + 1) & lzaWindowMask
			if d.modelByteCount < lzaScaleRange {
				d.modelByteCount++
			}
			continue
		}

		lengthVal, err := d.decodeLength()
		if err != nil {
			return nil, err
		}
		highPos, err := d.decodeHighPos()
		if err != nil {
			return nil, err
		}
		lowPos, err := d.decodeLowPos()
		if err != nil {
			return nil, err
		}

		matchLen := lengthVal + lzaMatchThreshold
		if emitted+matchLen > totalBytes {
			return nil, fmt.Errorf("hpack: LZA match overflows output (%d + %d > %d)", emitted, matchLen, totalBytes)
		}

		pos := (highPos << 7) | lowPos
		pos = d.bufIndex - pos
		if d.isText {
			pos -= matchLen
		}
		pos &= lzaWindowMask

		if d.modelByteCount < lzaScaleRange {
			d.modelByteCount += uint32(matchLen)
		}

		for i := 0; i < matchLen; i++ {
			b := d.textBuf[pos]
			pos = (pos + 1) & lzaWindowMask
			if emitted < origLen {
				out[emitted] = b
			} else {
				checkSum[emitted-origLen] = b
			}
			emitted++
			d.textBuf[d.bufIndex] = b
			d.bufIndex = (d.bufIndex + 1) & lzaWindowMask
		}
	}

	want := lzaChecksumBin
	if d.isText {
		want = lzaChecksumText
	}
	if checkSum != want {
		return nil, fmt.Errorf("hpack: LZA checksum sentinel mismatch (got %x, want %x)", checkSum, want)
	}
	return out, nil
}
