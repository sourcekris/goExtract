package os2pack

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
)

const (
	ftcDescTableLen     = 433
	ftcLeafLimitWO      = ftcDescTableLen * 4 // 1732
	ftcNodeTableLen     = (ftcDescTableLen + 2) * 2
	ftcExtraStepLen     = 129
	ftcPresetDictLen    = 4986
	ftcTablesUncompLen  = 7842
	ftcLZWindowLen      = 65536
	ftcLZWindowMask     = ftcLZWindowLen - 1
	ftcLZEscapeByte     = 0x9e
	ftcModeFT19         = 1
	ftcModeFT21         = 2
	ftcMRURingSize      = 32
	ftcMRURingMask      = ftcMRURingSize - 1
	ftcSymLenClassStart = 0x100
	ftcSymRecentStart   = 0x181
	ftcSymMatchDist     = 0x191
	ftcSymLenPos        = 0x1a1
	ftcCSFresh          = 0
	ftcCSSingle         = 1
	ftcCSCombine        = 2
	ftcCSChainStep1     = 3
	ftcCSChainStep2     = 4
	ftcCSChainStep3     = 5
	ftcCSChainTerminal  = 6
	ftcStreamThresh1    = 20736
	ftcStreamThresh2    = 37120
	ftcStreamDisabled   = 0x40000000
)

type ftcBaseTables struct {
	descriptorWeights [ftcDescTableLen]uint16
	digitChainWeights [ftcDescTableLen]uint16
	typeTable         [ftcDescTableLen]uint16
	extraStepTable    [ftcExtraStepLen]uint16
	presetDict        [ftcPresetDictLen]byte
}

var (
	ftcTablesOnce sync.Once
	ftcBase       ftcBaseTables
	ftcTablesErr  error
)

func loadFTCTables() (*ftcBaseTables, error) {
	ftcTablesOnce.Do(func() {
		zr, err := zlib.NewReader(bytes.NewReader(ftcompTablesZlib))
		if err != nil {
			ftcTablesErr = err
			return
		}
		defer zr.Close()
		raw, err := io.ReadAll(zr)
		if err != nil {
			ftcTablesErr = err
			return
		}
		if len(raw) != ftcTablesUncompLen {
			ftcTablesErr = fmt.Errorf("ftcomp: bootstrap table length %d != %d", len(raw), ftcTablesUncompLen)
			return
		}
		p := 0
		for i := 0; i < ftcDescTableLen; i++ {
			ftcBase.descriptorWeights[i] = binary.LittleEndian.Uint16(raw[p : p+2])
			p += 2
		}
		for i := 0; i < ftcDescTableLen; i++ {
			ftcBase.digitChainWeights[i] = binary.LittleEndian.Uint16(raw[p : p+2])
			p += 2
		}
		for i := 0; i < ftcDescTableLen; i++ {
			ftcBase.typeTable[i] = binary.LittleEndian.Uint16(raw[p : p+2])
			p += 2
		}
		for i := 0; i < ftcExtraStepLen; i++ {
			ftcBase.extraStepTable[i] = binary.LittleEndian.Uint16(raw[p : p+2])
			p += 2
		}
		copy(ftcBase.presetDict[:], raw[p:p+ftcPresetDictLen])
	})
	if ftcTablesErr != nil {
		return nil, ftcTablesErr
	}
	return &ftcBase, nil
}

// Binary trie for canonical MSB-first Huffman decoding (supports codes up to 64 bits).
type ftcHuffNode struct {
	child [2]int32 // 0 means empty
	sym   int32    // >= 0 for leaf
}

type ftcHuffDec struct {
	nodes []ftcHuffNode
}

func newFTCHuffDec() *ftcHuffDec {
	return &ftcHuffDec{
		nodes: []ftcHuffNode{{sym: -1}},
	}
}

func (h *ftcHuffDec) addCode(code uint64, nbits uint, sym int32) error {
	if nbits == 0 || nbits > 64 {
		return errors.New("ftcomp: invalid huffman code length")
	}
	cur := int32(0)
	for i := int(nbits) - 1; i >= 0; i-- {
		bit := int((code >> uint(i)) & 1)
		nxt := h.nodes[cur].child[bit]
		if nxt == 0 {
			nxt = int32(len(h.nodes))
			h.nodes = append(h.nodes, ftcHuffNode{sym: -1})
			h.nodes[cur].child[bit] = nxt
		}
		cur = nxt
	}
	h.nodes[cur].sym = sym
	return nil
}

// ftcBitReader reads MSB-first bits from src starting at startPos, returning 0
// bits past EOF (matching FTCOMP's truncation-tolerant bitstream semantics).
type ftcBitReader struct {
	src      []byte
	startPos int
	bitPos   int // total bits consumed relative to startPos
}

func (b *ftcBitReader) readBit() uint32 {
	byteIdx := b.startPos + (b.bitPos >> 3)
	shift := uint(7 - (b.bitPos & 7))
	b.bitPos++
	if byteIdx < 0 || byteIdx >= len(b.src) {
		return 0
	}
	return uint32((b.src[byteIdx] >> shift) & 1)
}

func (b *ftcBitReader) peekBits(n int) uint32 {
	var v uint32
	for i := 0; i < n; i++ {
		byteIdx := b.startPos + ((b.bitPos + i) >> 3)
		shift := uint(7 - ((b.bitPos + i) & 7))
		var bit uint32
		if byteIdx >= 0 && byteIdx < len(b.src) {
			bit = uint32((b.src[byteIdx] >> shift) & 1)
		}
		v = (v << 1) | bit
	}
	return v
}

func (b *ftcBitReader) consume(n int) {
	b.bitPos += n
}

func (b *ftcBitReader) endOffset() int {
	return b.startPos + ((b.bitPos + 7) >> 3)
}

func (b *ftcBitReader) readSym(h *ftcHuffDec) uint16 {
	cur := int32(0)
	for guard := 0; guard < 64; guard++ {
		bit := b.readBit()
		nxt := h.nodes[cur].child[bit]
		if nxt == 0 {
			return 0
		}
		cur = nxt
		if h.nodes[cur].sym >= 0 {
			return uint16(h.nodes[cur].sym)
		}
	}
	return 0
}

type ftcMRURing struct {
	buf [ftcMRURingSize]uint16
	idx uint
}

func (r *ftcMRURing) peek(n uint) uint16 {
	return r.buf[(r.idx+n)&ftcMRURingMask]
}

func (r *ftcMRURing) push(v uint16) {
	r.idx = (r.idx - 1) & ftcMRURingMask
	r.buf[r.idx] = v
}

func (r *ftcMRURing) promote(n uint, v uint16) {
	for i := int(n) - 1; i >= 0; i-- {
		r.buf[(r.idx+uint(i)+1)&ftcMRURingMask] = r.buf[(r.idx+uint(i))&ftcMRURingMask]
	}
	r.buf[r.idx&ftcMRURingMask] = v
}

type ftcMRURank struct {
	mru  uint16
	mru2 uint16
}

func (mr *ftcMRURank) init() {
	mr.mru = 0
	mr.mru2 = 1
}

func (mr *ftcMRURank) unrank(dv uint16, mode uint) uint16 {
	var out uint16
	if mode >= ftcModeFT21 {
		switch dv {
		case 0x100:
			out = mr.mru
		case 0x101:
			out = mr.mru2
			mr.mru2 = mr.mru
		default:
			v := dv
			lo, hi := mr.mru, mr.mru2
			if lo > hi {
				lo, hi = hi, lo
			}
			if lo <= v {
				v++
			}
			if hi <= v {
				v++
			}
			out = v
			mr.mru2 = mr.mru
		}
	} else {
		if dv == 0x100 {
			out = mr.mru
		} else {
			out = dv
		}
	}
	mr.mru = out
	return out
}

type ftcDecState struct {
	tbls           ftcBaseTables
	rawWeights     [ftcDescTableLen]uint16
	ringLenPos     ftcMRURing
	ringMatchDist  ftcMRURing
	parentBit      [ftcNodeTableLen]uint16
	leafWeight     [ftcDescTableLen]uint16
	sortScratch    [512]uint16
	qWeight        [512]uint16
	decA           *ftcHuffDec
	decBReal       *ftcHuffDec
	decB           *ftcHuffDec
	decDescriptor  *ftcHuffDec
	decDigitChain  *ftcHuffDec
	mode           uint
	lastMode       uint
	streamPos      uint32
	m0, m1, m2, m3 uint16
}

func (ds *ftcDecState) sortRange(stackBase, firstIndex uint) {
	ds.sortScratch[stackBase+1] = uint16(firstIndex)
	ds.sortScratch[stackBase+2] = uint16(stackBase)
	sp := stackBase + 3
	for {
		hi := sp - 1
		sp -= 2
		lo := uint(ds.sortScratch[sp])
		hi = uint(ds.sortScratch[hi])
		for {
			nextHi := hi
			var nextLo uint
			if hi-lo <= 16 {
				insEnd := lo + 1
				nextLo = hi
				if insEnd <= hi {
					scanPos := insEnd
					for {
						key := ds.sortScratch[scanPos]
						keyW := ds.qWeight[scanPos]
						shiftFrom := lo
						if ds.qWeight[lo] < keyW {
							shiftScan := lo
							for {
								if insEnd <= shiftFrom {
									break
								}
								shiftFrom++
								shiftScan++
								if ds.qWeight[shiftScan] >= keyW {
									break
								}
							}
						}
						shiftLen := insEnd - shiftFrom
						if shiftLen > 0 {
							copy(ds.sortScratch[shiftFrom+1:shiftFrom+1+shiftLen], ds.sortScratch[shiftFrom:shiftFrom+shiftLen])
							copy(ds.qWeight[shiftFrom+1:shiftFrom+1+shiftLen], ds.qWeight[shiftFrom:shiftFrom+shiftLen])
						}
						ds.sortScratch[shiftFrom] = key
						ds.qWeight[shiftFrom] = keyW
						scanPos++
						insEnd++
						if insEnd > hi {
							break
						}
					}
				}
			} else {
				pivotIdx := (hi + lo) >> 1
				pivotW := ds.qWeight[pivotIdx]
				left, right := lo, hi
				for {
					for ds.qWeight[left] < pivotW {
						left++
					}
					for pivotW < ds.qWeight[right] {
						right--
					}
					if left <= right {
						ds.sortScratch[left], ds.sortScratch[right] = ds.sortScratch[right], ds.sortScratch[left]
						ds.qWeight[left], ds.qWeight[right] = ds.qWeight[right], ds.qWeight[left]
						left++
						right--
					}
					if left > right {
						break
					}
				}
				if right-lo < hi-left {
					nextLo = lo
					nextHi = right
					if left < hi {
						ds.sortScratch[sp] = uint16(left)
						ds.sortScratch[sp+1] = uint16(hi)
						sp += 2
					}
				} else {
					nextLo = left
					if lo < right {
						ds.sortScratch[sp] = uint16(lo)
						ds.sortScratch[sp+1] = uint16(right)
						sp += 2
					}
				}
			}
			lo = nextLo
			hi = nextHi
			if lo >= hi {
				break
			}
		}
		if stackBase+1 == sp {
			return
		}
	}
}

func (ds *ftcDecState) setParent(childWO, parentWO uint, isChild0 bool) {
	v := uint16(parentWO >> 2)
	if isChild0 {
		v |= 0x8000
	}
	ds.parentBit[childWO>>2] = v
}

func (ds *ftcDecState) buildTree() bool {
	var numLeaves, unitWeightCount, unitChainIdx, lastNonUnit uint
	for wo := uint(0); wo < ftcLeafLimitWO; wo += 4 {
		carry := wo
		w := ds.leafWeight[wo>>2]
		if w != 0 {
			if w == 1 {
				carry = lastNonUnit
				ds.sortScratch[numLeaves] = ds.sortScratch[unitChainIdx]
				numLeaves++
				ds.sortScratch[unitChainIdx] = uint16(wo)
				unitWeightCount++
				unitChainIdx++
			} else {
				ds.sortScratch[numLeaves] = uint16(wo)
				numLeaves++
			}
		}
		lastNonUnit = carry
	}
	if numLeaves == 0 {
		return false
	}
	if numLeaves == 1 {
		ds.sortScratch[1] = ds.sortScratch[unitWeightCount]
		numLeaves = 2
		ds.sortScratch[unitWeightCount] = uint16(lastNonUnit)
		unitWeightCount++
		ds.leafWeight[lastNonUnit>>2] = 1
	}
	for qi := uint(0); qi < numLeaves; qi++ {
		ds.qWeight[qi] = ds.leafWeight[ds.sortScratch[qi]>>2]
	}
	ds.sortRange(numLeaves-1, unitWeightCount)

	nextInternal := uint(ftcLeafLimitWO)
	front := uint(0)
	if numLeaves != 2 {
		rem := numLeaves
		for {
			rem--
			child0 := uint(ds.sortScratch[front])
			child1 := uint(ds.sortScratch[front+1])
			mergedW := ds.qWeight[front+1] + ds.qWeight[front]
			searchLo := front + 2
			front++
			mid := (numLeaves + searchLo) >> 1
			searchHi := numLeaves
			insertPos := mid
			if searchLo < numLeaves {
				for {
					if ds.qWeight[mid] < mergedW {
						searchLo = mid + 1
						mid = searchHi
					}
					insertPos = (searchLo + mid) >> 1
					cont := searchLo < mid
					searchHi = mid
					mid = insertPos
					if !cont {
						break
					}
				}
			}
			shiftCount := int(insertPos-1) - int(front)
			if shiftCount > 0 {
				copy(ds.sortScratch[front:front+uint(shiftCount)], ds.sortScratch[front+1:front+1+uint(shiftCount)])
				copy(ds.qWeight[front:front+uint(shiftCount)], ds.qWeight[front+1:front+1+uint(shiftCount)])
			}
			ds.sortScratch[insertPos-1] = uint16(nextInternal)
			ds.qWeight[insertPos-1] = mergedW
			ds.setParent(child0, nextInternal, true)
			ds.setParent(child1, nextInternal, false)
			nextInternal += 4
			if rem == 2 {
				break
			}
		}
	}
	ds.setParent(uint(ds.sortScratch[front]), nextInternal, true)
	ds.setParent(uint(ds.sortScratch[front+1]), nextInternal, false)
	return true
}

func (ds *ftcDecState) buildDecoder() (*ftcHuffDec, error) {
	hd := newFTCHuffDec()
	for wo := uint(0); wo < ftcLeafLimitWO; wo += 4 {
		if ds.parentBit[wo>>2] == 0 {
			continue
		}
		var code uint64
		var nbits uint
		cur := wo
		for {
			pb := ds.parentBit[cur>>2]
			if pb == 0 {
				break
			}
			if nbits >= 64 {
				return nil, errors.New("ftcomp: huffman code too deep")
			}
			if pb&0x8000 != 0 {
				code |= 1 << nbits
			}
			nbits++
			cur = uint(pb&0x7fff) << 2
		}
		if err := hd.addCode(code, nbits, int32(wo>>2)); err != nil {
			return nil, err
		}
	}
	return hd, nil
}

func (ds *ftcDecState) computeScaledFreq(mult0, mult1 uint) bool {
	clear(ds.parentBit[:])
	clear(ds.leafWeight[:])
	var maxW uint16
	for i := 0; i < ftcDescTableLen; i++ {
		raw := ds.rawWeights[i]
		if raw != 0 {
			mult := mult1
			if ds.tbls.typeTable[i] == 0 {
				mult = mult0
			}
			v := uint16((uint(raw) * mult) & 0xffff)
			ds.leafWeight[i] = v
			if maxW < v {
				maxW = v
			}
		}
	}
	scale := uint(0)
	if maxW >= 0x100 {
		scale = 0xffff / uint(maxW)
	}
	if scale != 0 {
		for i := 0; i < ftcDescTableLen; i++ {
			w := ds.leafWeight[i]
			v := (uint(w) * scale) >> 8
			if w != 0 && v == 0 {
				v = 1
			}
			ds.leafWeight[i] = uint16(v)
		}
	}
	return ds.buildTree()
}

func (ds *ftcDecState) scaleFrequencies() error {
	ds.decB = nil
	if !ds.computeScaledFreq(uint(ds.m0), uint(ds.m1)) {
		return errors.New("ftcomp: failed to build table A")
	}
	var err error
	ds.decA, err = ds.buildDecoder()
	if err != nil {
		return err
	}
	ds.decB = ds.decA
	if ds.m2 != ds.m1 || ds.m0 != ds.m3 {
		if ds.m2 != 0 || ds.m3 != 0 {
			if !ds.computeScaledFreq(uint(ds.m3), uint(ds.m2)) {
				return errors.New("ftcomp: failed to build table B")
			}
			ds.decBReal, err = ds.buildDecoder()
			if err != nil {
				return err
			}
			ds.decB = ds.decBReal
		}
	}
	return nil
}

func (ds *ftcDecState) ensureDigitChain(mode uint) error {
	ds.mode = mode
	if ds.lastMode == mode {
		return nil
	}
	ds.lastMode = mode
	if mode >= ftcModeFT21 {
		ds.tbls.typeTable[320] = 1
		ds.tbls.extraStepTable[64] = 2
	} else {
		ds.tbls.typeTable[320] = 0
		ds.tbls.extraStepTable[64] = 0
	}
	clear(ds.parentBit[:])
	for i := 0; i < ftcDescTableLen; i++ {
		ds.leafWeight[i] = ds.tbls.digitChainWeights[i]
	}
	if mode >= ftcModeFT21 {
		ds.leafWeight[252] = 4
		ds.leafWeight[253] = 4
		ds.leafWeight[254] = 0
		ds.leafWeight[255] = 0
		ds.leafWeight[257] = 0x78
	}
	if !ds.buildTree() {
		return errors.New("ftcomp: failed to build digit-chain tree")
	}
	var err error
	ds.decDigitChain, err = ds.buildDecoder()
	return err
}

func safeByte(b []byte, idx int) byte {
	if idx < 0 || idx >= len(b) {
		return 0
	}
	return b[idx]
}

func safeU16LE(b []byte, idx int) uint16 {
	return uint16(safeByte(b, idx)) | (uint16(safeByte(b, idx+1)) << 8)
}

type ftcStage1State struct {
	chainState    uint
	tableSel      uint
	streamPosEst  uint32
	lastDigitForm uint
	chainAltFlag  bool
	mtfSingle     ftcMRURank
	mtfForm0      ftcMRURank
	mtfForm1      ftcMRURank
	mtfForm2      ftcMRURank
	mtfChain      ftcMRURank
	mtfAlt        ftcMRURank
}

func (st *ftcStage1State) init(ds *ftcDecState) {
	*st = ftcStage1State{
		chainState:   ftcCSFresh,
		streamPosEst: ftcStreamDisabled,
	}
	if ds.mode >= ftcModeFT21 {
		st.streamPosEst = ds.streamPos
	}
	st.mtfSingle.init()
	st.mtfForm0.init()
	st.mtfForm1.init()
	st.mtfForm2.init()
	st.mtfChain.init()
	st.mtfAlt.init()
	clear(ds.ringMatchDist.buf[:])
	ds.ringMatchDist.idx = ftcMRURingSize
	clear(ds.ringLenPos.buf[:])
	ds.ringLenPos.idx = ftcMRURingSize
}

func (st *ftcStage1State) readFresh(ds *ftcDecState, br *ftcBitReader, out *[]byte) {
	chainState := uint(ftcCSFresh)
	var gateDelta uint32
	posBefore := len(*out)

	hd := ds.decA
	if st.tableSel != 0 {
		hd = ds.decB
	}
	sym := uint(br.readSym(hd))
	st.tableSel = uint(ds.tbls.typeTable[sym])

	switch {
	case sym < ftcSymLenClassStart:
		gateDelta = 1
		*out = append(*out, byte(sym))
		if sym == ftcLZEscapeByte && ds.mode >= ftcModeFT21 {
			*out = append(*out, 0xff)
		}
	case sym < ftcSymRecentStart:
		lenOff := sym - ftcSymLenClassStart
		*out = append(*out, ftcLZEscapeByte, byte(lenOff))
		chainState = uint(ds.tbls.extraStepTable[lenOff])
		if chainState != ftcCSFresh {
			if chainState <= ftcCSCombine {
				gateDelta = uint32(lenOff&0x3f) + 3
			}
			st.chainAltFlag = lenOff == 0x40 && ds.mode >= ftcModeFT21
			ds.ringLenPos.push(uint16(posBefore + 1))
		}
	case sym < ftcSymMatchDist:
		w := safeU16LE(*out, posBefore+383-int(sym))
		*out = append(*out, byte(w), byte(w>>8))
		if byte(w) == ftcLZEscapeByte {
			gateDelta = 1
		} else {
			gateDelta = 2
		}
		ds.ringMatchDist.push(w)
	case sym >= ftcSymLenPos:
		nWords := sym - ftcSymLenPos
		srcPos := int(ds.ringLenPos.peek(nWords))
		*out = append(*out, ftcLZEscapeByte)
		pair := safeU16LE(*out, srcPos)
		src0 := byte(pair)
		*out = append(*out, byte(pair), byte(pair>>8))
		if src0 == 0x80 {
			w2 := safeU16LE(*out, srcPos+2)
			*out = append(*out, byte(w2), byte(w2>>8))
		} else if src0&0x40 != 0 {
			*out = append(*out, safeByte(*out, srcPos+2))
		}
		if src0 <= 0x80 && ds.tbls.extraStepTable[src0] < 3 {
			gateDelta = uint32(src0&0x3f) + 3
		} else {
			gateDelta = uint32(pair>>8) + 0x43
		}
		ds.ringLenPos.promote(nWords, uint16(posBefore+1))
	default:
		nWords := sym - ftcSymMatchDist
		w := ds.ringMatchDist.peek(nWords)
		*out = append(*out, byte(w), byte(w>>8))
		if byte(w) == ftcLZEscapeByte {
			gateDelta = 1
		} else {
			gateDelta = 2
		}
		ds.ringMatchDist.promote(nWords, w)
	}
	st.streamPosEst += gateDelta
	st.chainState = chainState
}

func (st *ftcStage1State) readChainCont(ds *ftcDecState, br *ftcBitReader, out *[]byte) {
	chainState := st.chainState
	var gateDelta uint32

	if chainState > ftcCSCombine {
		digit := br.readSym(ds.decDigitChain)
		chainState++
		if chainState == ftcCSChainTerminal {
			chainState = ftcCSFresh
			digit = st.mtfChain.unrank(digit, ds.mode)
		} else if ds.mode >= ftcModeFT21 {
			if digit < 0x100 {
				digit += 2
			} else {
				digit -= 0x100
			}
			if chainState == ftcCSChainStep2 {
				gateDelta = uint32(digit) + 0x43
			}
		} else if digit == 0x100 {
			digit = 0
		} else {
			digit++
		}
		*out = append(*out, byte(digit))
	} else {
		var imm, formSel uint
		if chainState == ftcCSCombine {
			w9 := br.peekBits(9)
			var width int
			switch {
			case st.chainAltFlag:
				imm = uint((w9 >> 7) & 0x3)
				width = 2
				formSel = st.lastDigitForm
			case (w9 & 0x100) == 0:
				imm = uint((w9 >> 4) & 0xf)
				width = 5
				formSel = 0
			case st.streamPosEst < ftcStreamThresh1:
				imm = uint((w9 >> 2) & 0x3f)
				width = 7
				formSel = 1
			case (w9 & 0x80) != 0:
				if st.streamPosEst < ftcStreamThresh2 {
					imm = uint((w9 >> 1) & 0x3f)
					width = 8
				} else {
					imm = uint(w9 & 0x7f)
					width = 9
				}
				formSel = 2
			default:
				imm = uint((w9 >> 1) & 0x3f)
				width = 8
				formSel = 1
			}
			br.consume(width)
			st.lastDigitForm = formSel
		}
		digit := br.readSym(ds.decDigitChain)
		if chainState == ftcCSSingle {
			unranked := st.mtfSingle.unrank(digit, ds.mode)
			*out = append(*out, byte(unranked))
		} else {
			var shiftAmt, base, unranked uint
			switch {
			case st.chainAltFlag:
				unranked = uint(st.mtfAlt.unrank(digit, ds.mode))
				shiftAmt, base = 2, 0x40
			case formSel == 0:
				unranked = uint(st.mtfForm0.unrank(digit, ds.mode))
				shiftAmt, base = 4, 0x10
			case formSel == 1:
				unranked = uint(st.mtfForm1.unrank(digit, ds.mode))
				shiftAmt, base = 6, 0x44
			case st.streamPosEst < ftcStreamThresh2:
				unranked = uint(st.mtfForm2.unrank(digit, ds.mode))
				shiftAmt, base = 6, 0x144
			default:
				unranked = uint(st.mtfForm2.unrank(digit, ds.mode))
				shiftAmt, base = 7, 0xa2
			}
			assembled := (((unranked + base) << shiftAmt) + imm) & 0xffff
			*out = append(*out, byte(assembled), byte(assembled>>8))
		}
		chainState = ftcCSFresh
	}
	st.streamPosEst += gateDelta
	st.chainState = chainState
}

func (ds *ftcDecState) decodeStage1(src []byte, blockStart int) ([]byte, int, error) {
	lenField := int(safeU16LE(src, blockStart))
	if lenField == 0xffff {
		rawLen := int(safeU16LE(src, blockStart+2))
		out := make([]byte, rawLen)
		avail := len(src) - (blockStart + 4)
		if avail > rawLen {
			avail = rawLen
		}
		if avail > 0 {
			copy(out, src[blockStart+4:blockStart+4+avail])
		}
		return out, blockStart + 4 + rawLen, nil
	}

	ds.m0 = uint16(safeByte(src, blockStart+2))
	ds.m1 = uint16(safeByte(src, blockStart+3))
	ds.m2 = uint16(safeByte(src, blockStart+4))
	ds.m3 = uint16(safeByte(src, blockStart+5))

	br := &ftcBitReader{src: src, startPos: blockStart + 6}

	sym := 0
	for sym < ftcDescTableLen {
		val := br.readSym(ds.decDescriptor)
		if val == 0x100 {
			for n := 0; n < 0x10 && sym < ftcDescTableLen; n++ {
				ds.rawWeights[sym] = 0
				sym++
			}
		} else {
			ds.rawWeights[sym] = val & 0xff
			sym++
		}
	}
	if err := ds.scaleFrequencies(); err != nil {
		return nil, 0, err
	}

	out := make([]byte, 0, lenField+8)
	var st ftcStage1State
	st.init(ds)
	for len(out) < lenField {
		if st.chainState == ftcCSFresh {
			st.readFresh(ds, br, &out)
		} else {
			st.readChainCont(ds, br, &out)
		}
	}
	return out, br.endOffset(), nil
}

type ftcStage2 struct {
	ring     [ftcLZWindowLen]byte
	ringPos  uint
	totalLen int64
	capLimit int64
	out      []byte
}

func (hb *ftcStage2) emit(b byte) error {
	hb.ring[hb.ringPos&ftcLZWindowMask] = b
	hb.ringPos = (hb.ringPos + 1) & ftcLZWindowMask
	hb.totalLen++
	if hb.totalLen > hb.capLimit {
		return errors.New("ftcomp: output exceeds expected limit")
	}
	hb.out = append(hb.out, b)
	return nil
}

func (hb *ftcStage2) copyHist(dist, length int) error {
	for i := 0; i < length; i++ {
		srcIdx := (hb.ringPos - 1 - uint(dist)) & ftcLZWindowMask
		if err := hb.emit(hb.ring[srcIdx]); err != nil {
			return err
		}
	}
	return nil
}

func (hb *ftcStage2) expandLZ(stage1 []byte, srcPos, srcLen int, mode uint) error {
	litEsc := byte(0x40)
	if mode >= ftcModeFT21 {
		litEsc = 0xff
	}
	s := 0
	for s < srcLen {
		cur := safeByte(stage1, srcPos+s)
		if cur != ftcLZEscapeByte {
			if err := hb.emit(cur); err != nil {
				return err
			}
			s++
			continue
		}
		var flag byte
		if s+1 < srcLen {
			flag = safeByte(stage1, srcPos+s+1)
		}
		switch {
		case flag == litEsc:
			if err := hb.emit(ftcLZEscapeByte); err != nil {
				return err
			}
			s += 2
		case flag == 0x80:
			var lenByte byte
			if s+2 < srcLen {
				lenByte = safeByte(stage1, srcPos+s+2)
			}
			dist := int(safeU16LE(stage1, srcPos+s+3))
			if err := hb.copyHist(dist, int(lenByte)+0x43); err != nil {
				return err
			}
			s += 5
		case (flag & 0x40) == 0:
			var distByte byte
			if s+2 < srcLen {
				distByte = safeByte(stage1, srcPos+s+2)
			}
			if err := hb.copyHist(int(distByte), int(flag)+3); err != nil {
				return err
			}
			s += 3
		default:
			dist := int(safeU16LE(stage1, srcPos+s+2))
			if err := hb.copyHist(dist, int(flag&0x3f)+3); err != nil {
				return err
			}
			s += 4
		}
	}
	return nil
}

func (hb *ftcStage2) decodeStage2(stage1 []byte, mode uint) error {
	hb.out = hb.out[:0]
	p := 0
	for p < len(stage1) {
		if p+2 > len(stage1) {
			return errors.New("ftcomp: truncated stage-2 chunk header")
		}
		chunkLen := int(binary.LittleEndian.Uint16(stage1[p : p+2]))
		p += 2
		if chunkLen < 1 || p+chunkLen > len(stage1) {
			return errors.New("ftcomp: invalid stage-2 chunk length")
		}
		bodyPos := p
		p += chunkLen
		bodyLen := chunkLen - 1
		if stage1[bodyPos] == 0 {
			for i := 0; i < bodyLen; i++ {
				if err := hb.emit(stage1[bodyPos+1+i]); err != nil {
					return err
				}
			}
		} else {
			if err := hb.expandLZ(stage1, bodyPos+1, bodyLen, mode); err != nil {
				return err
			}
		}
	}
	return nil
}

func ftcRLE21(ds *ftcDecState, input []byte, dst *bytes.Buffer) error {
	total := len(input)
	if total == 0 {
		return nil
	}
	marker := input[0]
	if marker == 0xff {
		if total > 1 {
			dst.Write(input[1:])
		}
		return nil
	}
	cnt := int(safeU16LE(input, 1))
	if cnt > total {
		return errors.New("ftcomp: RLE21 control region out of bounds")
	}
	tailStart := (total - cnt) & 0xffff

	for p := 0; p < 256; p++ {
		ds.sortScratch[p] = uint16(p * 4)
		ds.leafWeight[p] = 0
	}
	for p := 0; p < tailStart; p++ {
		ds.leafWeight[input[p]]++
	}
	for p := 0; p < 256; p++ {
		ds.qWeight[p] = ds.leafWeight[p]
	}
	ds.sortRange(0xff, 0)
	for p := 0; p < 256; p++ {
		byteVal := ds.sortScratch[p]
		ds.leafWeight[byteVal>>2] = uint16(0xff - p)
	}

	tailPos := tailStart
	srcPos := 3
	for srcPos < tailStart {
		idx := bytes.IndexByte(input[srcPos:tailStart], marker)
		if idx < 0 {
			dst.Write(input[srcPos:tailStart])
			break
		}
		if idx > 0 {
			dst.Write(input[srcPos : srcPos+idx])
		}
		srcPos += idx
		ctrl := safeByte(input, tailPos)
		tailPos++
		rank := ds.leafWeight[ctrl]
		if rank == 0xff {
			dst.WriteByte(marker)
		} else {
			rep := safeByte(input, srcPos+1)
			count := int(rank) + 4
			for k := 0; k < count; k++ {
				dst.WriteByte(rep)
			}
			srcPos++
		}
		srcPos++
	}
	return nil
}

// decodeFTCOMP decompresses an IBM OS/2 PACK2 (FTCOMP fT19/fT21) member stream.
func decodeFTCOMP(src []byte, expectedLen int64) ([]byte, error) {
	if len(src) < 4 {
		return nil, errors.New("ftcomp: compressed data too short")
	}
	if _, err := archiveutil.CheckOutputSize(expectedLen, 0); err != nil {
		return nil, err
	}
	base, err := loadFTCTables()
	if err != nil {
		return nil, err
	}

	var ds ftcDecState
	ds.tbls = *base
	for i := 0; i < ftcDescTableLen; i++ {
		ds.leafWeight[i] = ds.tbls.descriptorWeights[i]
	}
	if !ds.buildTree() {
		return nil, errors.New("ftcomp: failed to build descriptor tree")
	}
	ds.decDescriptor, err = ds.buildDecoder()
	if err != nil {
		return nil, err
	}
	ds.streamPos = ftcPresetDictLen
	if err := ds.ensureDigitChain(ftcModeFT19); err != nil {
		return nil, err
	}

	var hb ftcStage2
	hb.capLimit = expectedLen + 65536
	if hb.capLimit < 65536 {
		hb.capLimit = 65536
	}
	copy(hb.ring[:ftcPresetDictLen], ds.tbls.presetDict[:])
	hb.ringPos = ftcPresetDictLen

	var out bytes.Buffer
	if expectedLen > 0 {
		capHint, err := archiveutil.CheckOutputSize(expectedLen, 0)
		if err != nil {
			return nil, fmt.Errorf("os2pack: ftcomp: %w", err)
		}
		out.Grow(capHint)
	}

	pos := 4
	iter := 0
	for pos+4 <= len(src) {
		var mode uint
		tag := string(src[pos : pos+4])
		if tag == "fT21" {
			mode = ftcModeFT21
		} else if tag == "fT19" {
			mode = ftcModeFT19
		} else {
			break
		}
		pos += 4

		if err := ds.ensureDigitChain(mode); err != nil {
			return nil, err
		}
		stage1, newPos, err := ds.decodeStage1(src, pos)
		if err != nil {
			return nil, err
		}
		if err := hb.decodeStage2(stage1, mode); err != nil {
			return nil, err
		}
		ds.streamPos += uint32(len(hb.out))
		pos = newPos
		if mode >= ftcModeFT21 {
			if err := ftcRLE21(&ds, hb.out, &out); err != nil {
				return nil, err
			}
		} else {
			out.Write(hb.out)
		}
		iter++
	}

	if iter == 0 {
		if int64(len(src)-pos) == expectedLen {
			out.Write(src[pos:])
		} else {
			return nil, errors.New("ftcomp: missing fT19/fT21 block tag")
		}
	}
	if expectedLen >= 0 && int64(out.Len()) != expectedLen {
		return nil, fmt.Errorf("ftcomp: size mismatch (got %d, want %d)", out.Len(), expectedLen)
	}
	return out.Bytes(), nil
}
