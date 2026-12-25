package acb

import (
	"encoding/binary"
	"errors"
	"math/bits"
)

// Native Go port of the ACB v2.00c (Associative Coder of Buyanovsky) decode engine,
// derived from the CC0 public-domain reconstruction (celebithil/acb-reconstruction).

const (
	memSize = 16 * 1024 * 1024 // 16 MiB flat model workspace (max offset ~15.5 MiB)

	fmtFast   = 0 // depth 31
	fmtNormal = 1 // depth 55
	fmtMax    = 2 // depth 95

	// Flat-image cell addresses (matching ACB v2.00c runtime layout).
	aMode          = 54468
	aDepth         = 54448
	aFmt           = 49488
	aTrieCnt       = 51788
	aCoderSeed     = 49424 // aBitBuf + 8192 (16-byte chunk overlap)
	aRangeLow      = 91148
	aRangeHigh     = 91152
	aRenormCount   = 91156
	aArena1        = 91164
	aArena2        = 91172
	aArena3        = 91180
	aEvIdx         = 91160
	aRingP         = 91168
	aRingB         = 91172
	aCtxIdx        = 91176
	aCtxBase       = 91180
	aRoot          = 91184
	aTailIdx       = 91188
	aWalkBase      = 91192
	aWend          = 91196
	aWritePos      = 91200
	aBitLim        = 91204
	aWalkSh        = 91208
	aSavePos       = 91212
	aTotal         = 91216
	aWalk          = 91220
	aWStk          = 91220
	aWCur          = 91228
	aAcc           = 91232
	aLoCnt         = 91236
	aLoTot         = 91240
	aOutPos        = 91244
	aOutEnd        = 91248
	aStartCur      = 91260
	aNodeCur       = 91264
	aNodeLen       = 91268
	aNodeHd        = 91272
	aDerivedLimit  = 91276
	aModelOrder    = 91280
	aClock         = 91284
	aThresholdA    = 91288
	aThresholdB    = 91292
	aThresholdC    = 91296
	aThresholdD    = 91300
	aFlagA         = 91304
	aLane          = 91308
	aM0            = 91312
	aM1            = 91316
	aM2            = 91320
	aM3            = 91324
	aOutBuf        = 91328
	aEvidenceDecay = 91332
	aGeom          = 91336

	aBitBuf    = 41232
	aWindowBuf = 41248
	aShifts    = 51796
	aFunnel    = 54616 // funnel rows (8 bytes/row)
	aWalkStack = 55376 // walker stack (up to aSymPtr)
	aSymPtr    = 60512
	aNodeBase  = 61536
	aSlot      = 63584
	aModelHead = 65632
	aModelCell = 66656
	aLane2     = 90636
	aLane3     = 90892
	aWalkPos   = 91888
	aTrieStart = 1763056
	aTrieNext  = 1763060
	aTrieBody  = 1763064
	aArena     = 15132400
	aTrieClr   = 15132400
	aCtxByte   = 15439600
)

var (
	seed200Config = [23]uint32{
		2662, 633, 321, 185, 77, 40, 24, 22, 18, 15, 13, 10, 7, 5, 3, 3, 2, 2, 2, 1, 1, 1, 1,
	}
	seed200Shifts = [3]uint32{10, 6, 4}

	errCorruptStream = errors.New("acb: corrupt or truncated bitstream")
)

func depthOfFormat(fmtCode uint32) uint32 {
	switch fmtCode {
	case fmtFast:
		return 0x1F // 31
	case fmtMax:
		return 0x5F // 95
	default:
		return 0x37 // 55
	}
}

type engine struct {
	mem        []byte
	in         []byte
	inPos      uint32
	out        []byte
	ctxAborted bool
	err        error
}

func newEngine() *engine {
	return &engine{
		mem: make([]byte, memSize),
	}
}

func (e *engine) reset() {
	clear(e.mem)
	e.in = nil
	e.inPos = 0
	e.out = nil
	e.ctxAborted = false
	e.err = nil
}

func (e *engine) r8(off uint32) byte {
	if uint64(off) >= memSize {
		e.err = errCorruptStream
		return 0
	}
	return e.mem[off]
}

func (e *engine) w8(off uint32, v byte) {
	if uint64(off) >= memSize {
		e.err = errCorruptStream
		return
	}
	e.mem[off] = v
}

func (e *engine) r16(off uint32) uint16 {
	if uint64(off)+2 > memSize {
		e.err = errCorruptStream
		return 0
	}
	return binary.LittleEndian.Uint16(e.mem[off:])
}

func (e *engine) w16(off uint32, v uint16) {
	if uint64(off)+2 > memSize {
		e.err = errCorruptStream
		return
	}
	binary.LittleEndian.PutUint16(e.mem[off:], v)
}

func (e *engine) r32(off uint32) uint32 {
	if uint64(off)+4 > memSize {
		e.err = errCorruptStream
		return 0
	}
	return binary.LittleEndian.Uint32(e.mem[off:])
}

func (e *engine) w32(off uint32, v uint32) {
	if uint64(off)+4 > memSize {
		e.err = errCorruptStream
		return
	}
	binary.LittleEndian.PutUint32(e.mem[off:], v)
}

func (e *engine) copyDwords(dst, src, nwords uint32) {
	nbytes := uint64(nwords) * 4
	if uint64(dst)+nbytes > memSize || uint64(src)+nbytes > memSize {
		e.err = errCorruptStream
		return
	}
	// Forward dword copy (matches native rep movsd semantics).
	for i := uint32(0); i < nwords; i++ {
		off := i * 4
		binary.LittleEndian.PutUint32(e.mem[dst+off:], binary.LittleEndian.Uint32(e.mem[src+off:]))
	}
}

func (e *engine) zeroDwords(dst, nwords uint32) uint32 {
	nbytes := uint64(nwords) * 4
	if uint64(dst)+nbytes > memSize {
		e.err = errCorruptStream
		return 0
	}
	clear(e.mem[dst : uint64(dst)+nbytes])
	return 0
}

func (e *engine) fillFF(base, nbytes uint32) {
	if uint64(base)+uint64(nbytes) > memSize {
		e.err = errCorruptStream
		return
	}
	s := e.mem[base : base+nbytes]
	for i := range s {
		s[i] = 0xff
	}
}

func (e *engine) bitTest(bitmap, bitnum uint32) uint32 {
	off := bitmap + (bitnum >> 3)
	if uint64(off) >= memSize {
		e.err = errCorruptStream
		return 0
	}
	return uint32((e.mem[off] >> (bitnum & 7)) & 1)
}

func (e *engine) bitToggle(bitmap, bitnum uint32) {
	off := bitmap + (bitnum >> 3)
	if uint64(off) >= memSize {
		e.err = errCorruptStream
		return
	}
	e.mem[off] ^= byte(1 << (bitnum & 7))
}

func (e *engine) btc32(bitmap, bitnum uint32) {
	off := bitmap + 4*(bitnum>>5)
	if uint64(off)+4 > memSize {
		e.err = errCorruptStream
		return
	}
	w := binary.LittleEndian.Uint32(e.mem[off:])
	w ^= 1 << (bitnum & 31)
	binary.LittleEndian.PutUint32(e.mem[off:], w)
}

func (e *engine) bitTest32(bitmap, bitnum uint32) bool {
	off := bitmap + 4*(bitnum>>5)
	if uint64(off)+4 > memSize {
		e.err = errCorruptStream
		return false
	}
	w := binary.LittleEndian.Uint32(e.mem[off:])
	return ((w >> (bitnum & 31)) & 1) != 0
}

func log2Floor(v uint32) uint32 {
	if v == 0 {
		return 0
	}
	return uint32(bits.Len32(v) - 1)
}

func (e *engine) streamRead(buf, count uint32) {
	if uint64(buf)+uint64(count) > memSize {
		e.err = errCorruptStream
		return
	}
	rem := uint32(len(e.in)) - e.inPos
	n := count
	if n > rem {
		n = rem
	}
	if n > 0 {
		copy(e.mem[buf:buf+n], e.in[e.inPos:e.inPos+n])
		e.inPos += n
	}
}

func (e *engine) streamWrite(buf, n uint32) {
	if uint64(buf)+uint64(n) > memSize {
		e.err = errCorruptStream
		return
	}
	if n == 0 {
		return
	}
	e.out = append(e.out, e.mem[buf:buf+n]...)
}

func (e *engine) codeChunkTransfer(bitpos uint32) uint32 {
	e.copyDwords(aBitBuf, aCoderSeed, 4)
	e.streamRead(aWindowBuf, 8192)
	return bitpos + 4294901760 // bitpos - 65536
}

func (e *engine) rangeRenormalize(codepos uint32) uint32 {
	cLow := uint32(1)
	cHigh := uint32(1)
	bc := e.r32(aRenormCount)
	e.w32(aRangeLow, e.r32(aRangeLow)<<1)
	e.w32(aRangeHigh, e.r32(aRangeHigh)<<1)
	for {
		if bc == 0 {
			break
		}
		bc--
		cLow++
		if int32(e.r32(aRangeLow)) >= 0 {
			break
		}
		e.w32(aRangeLow, e.r32(aRangeLow)<<1)
	}
	bc = e.r32(aRenormCount)
	for {
		if bc == 0 {
			break
		}
		bc--
		cHigh++
		if int32(e.r32(aRangeHigh)) < 0 {
			break
		}
		e.w32(aRangeHigh, e.r32(aRangeHigh)<<1)
	}
	e.w32(aRangeLow, 2147483647)
	if cLow > cHigh {
		cLow = cHigh
		e.w32(aRangeLow, 2147483648)
	}
	for cLow > 0 {
		cLow--
		if int32(e.r32(aRangeLow)) < 0 {
			e.bitToggle(aBitBuf, codepos)
		}
		codepos++
		e.w32(aRangeLow, e.r32(aRangeLow)<<1)
		e.w32(aRenormCount, e.r32(aRenormCount)-1)
	}
	e.w32(aRangeLow, 0)
	e.w32(aRangeHigh, 0xffffffff)
	return codepos
}

func (e *engine) lengthModelUpdate(sym uint32) {
	e.w16(aSlot+8*sym, e.r16(aSlot+8*sym)+5)
	ring := e.r32(aRingP)
	e.w32(aRingP, (ring+1)&4095)
	p := e.r32(aRingB) + 4*ring
	old := e.r32(p)
	e.w32(p, sym)
	if int32(old) < 0 {
		e.w32(aOutBuf, e.r32(aOutBuf)+5)
		return
	}
	e.w16(aSlot+8*old, e.r16(aSlot+8*old)-5)
}

func ladderHi(weight uint32, sel byte) uint32 {
	switch sel {
	case 0:
		return weight >> 4
	case 1:
		return weight >> 1
	case 2:
		return weight
	case 3:
		return (weight >> 1) + weight
	case 4:
		return weight << 1
	default:
		return (weight >> 1) + weight + weight
	}
}

func ladderLo(weight uint32, sel byte) uint32 {
	switch sel {
	case 0:
		return weight >> 3
	case 1:
		return weight << 1
	case 2:
		return (weight << 1) + weight
	case 3:
		return weight << 2
	case 4, 5, 6:
		return (weight << 2) + weight
	default:
		return weight << 3
	}
}

func (e *engine) ladder() {
	thr := e.r32(aThresholdD)
	ord := uint32(1)
	if thr >= 748 {
		ord += ord
	}
	if thr >= 895 {
		ord += ord
	}
	if thr >= 1161 {
		ord += ord
	}
	if thr >= 1391 {
		ord += ord
	}
	if thr >= 1599 {
		ord += ord
	}
	if thr >= 1807 {
		ord <<= 2
		e.w32(aThresholdC, 4096)
		e.w32(aThresholdB, 8192)
		e.w32(aThresholdA, 16384)
		if thr >= 1884 {
			ord <<= 3
		}
	}
	curOrd := e.r32(aModelOrder)
	if curOrd == ord {
		return
	}
	delta := ord - curOrd
	e.w32(aModelOrder, curOrd+delta)
	tot := e.r32(aM3)
	for i := uint32(0); i < 256; i++ {
		e.w32(aModelCell+8*i, e.r32(aModelCell+8*i)+delta)
	}
	e.w32(aM3, tot+256*delta)
}

func (e *engine) siftDown(sym uint32) {
	lo := e.r32(aModelHead + 4*sym)
	e.w32(lo, e.r32(lo)+0x10)
	hi := lo - 8
	for {
		lw := e.r32(lo)
		hw := e.r32(hi)
		if lw <= hw || lo <= aModelCell {
			break
		}
		e.w32(lo, hw)
		e.w32(hi, lw)
		a2 := e.r32(lo + 4)
		d2 := e.r32(hi + 4)
		e.w32(lo+4, d2)
		e.w32(hi+4, a2)
		e.w32(aModelHead+4*d2, lo)
		e.w32(aModelHead+4*a2, hi)
		lo -= 8
		hi -= 8
	}
}

func (e *engine) siftUp(sym uint32) {
	lo := e.r32(aModelHead + 4*sym)
	e.w32(lo, e.r32(lo)-0x10)
	hi := lo + 8
	for {
		lw := e.r32(lo)
		hw := e.r32(hi)
		if lw >= hw || hi >= 68704 {
			break
		}
		e.w32(lo, hw)
		e.w32(hi, lw)
		a2 := e.r32(lo + 4)
		d2 := e.r32(hi + 4)
		e.w32(lo+4, d2)
		e.w32(hi+4, a2)
		e.w32(aModelHead+4*d2, lo)
		e.w32(aModelHead+4*a2, hi)
		lo += 8
		hi += 8
	}
}

func rangeQ(rng, cum, total uint32) uint32 {
	if rng+1 != 0 {
		return uint32((uint64(rng+1) * uint64(cum)) / uint64(total))
	}
	if cum == total {
		return 0
	}
	return uint32((uint64(cum) << 32) / uint64(total))
}

func (e *engine) probeDec(quotient, base uint32) (entry uint32, cum uint32) {
	for g := uint32(0); g < 32; g++ {
		p := base + 0x40*g
		for i := uint32(0); i < 8; i++ {
			cum += e.r32(p + 8*i)
			if cum > quotient {
				return p + 8*i, cum
			}
		}
	}
	e.err = errCorruptStream
	return base, cum
}

func (e *engine) rangeStepDecode(modelTotal uint32, codepos *uint32, table uint32) uint32 {
	if modelTotal == 0 {
		e.err = errCorruptStream
		return 0
	}
	bitpos := *codepos
	rng := e.r32(aRangeHigh) - e.r32(aRangeLow)
	if (modelTotal << 1) > rng {
		bitpos = e.rangeRenormalize(bitpos)
		rng = 0xffffffff
	}

	n := e.r32(aRenormCount)
	acc := e.r32(aAcc)
	cur := bitpos + n
	brem := 0x21 - n
	for {
		brem--
		if brem == 0 {
			break
		}
		cb := e.bitTest(aBitBuf, cur)
		acc = (acc << 1) | cb
		cur++
	}
	e.w32(aAcc, acc)
	e.w32(aRenormCount, 0)
	rlow := e.r32(aRangeLow)
	d := acc - rlow

	var hi, lo, carry uint32
	if d == 0xffffffff {
		hi = modelTotal
		lo = 0
		if d+rlow < rlow {
			carry = 1
		}
	} else {
		dd := d + 1
		m := uint64(dd) * uint64(modelTotal)
		hi = uint32(m >> 32)
		lo = uint32(m)
		if hi != 0 {
			carry = 1
		}
	}
	t := lo - 1 - carry
	if t > lo {
		hi--
	}
	div := rng + 1
	var q uint32
	if div == 0 {
		q = hi
	} else {
		q = uint32(((uint64(hi) << 32) | uint64(t)) / uint64(div))
	}

	entry, cum := e.probeDec(q, table)
	if e.err != nil {
		return 0
	}

	e.w32(aRangeHigh, rlow+rangeQ(rng, cum, modelTotal)-1)
	e.w32(aRangeLow, rlow+rangeQ(rng, cum-e.r32(entry), modelTotal))

	rn := uint32(0x20)
	ts := e.r32(aRangeHigh)
	ent := ts
	rlow = e.r32(aRangeLow)
	ts ^= rlow
	if (ts & 0x80000000) == 0 {
		ptr := rlow
		for {
			if (ptr & 0x80000000) != 0 {
				e.bitToggle(aBitBuf, bitpos)
			}
			rn--
			bitpos++
			ptr += ptr
			ent = ent + ent + 1
			ts += ts
			if (ts & 0x80000000) != 0 {
				break
			}
			if rn == 0 {
				e.err = errCorruptStream
				return 0
			}
		}
		e.w32(aRangeLow, ptr)
		e.w32(aRangeHigh, ent)
	}
	e.w32(aRenormCount, rn)
	*codepos = bitpos
	return e.r32(entry + 4)
}

func (e *engine) processSymbol(symbol uint32, codepos *uint32, textBitpos uint32) uint32 {
	e.w32(aEvidenceDecay, e.r32(aEvidenceDecay)>>1)

	tmp := (e.r32(aDerivedLimit) >> 4) + 0x36
	ts := (e.r32(aThresholdA) >> 0xb) + 1
	ptr := (e.r32(aThresholdB) >> 0xa) + 1
	cnt := (e.r32(aThresholdC) >> 0x9) + 1
	wp := (e.r32(aThresholdD) >> 0x8) + 1
	hp := (e.r32(aThresholdD) >> 0x3) + 1
	tmp -= ts
	tmp -= ptr
	tmp -= cnt
	tmp -= wp
	tmp -= log2Floor(hp)
	tmp -= ts >> 1
	tmp -= ptr >> 1
	tmp -= cnt >> 1
	tmp -= wp >> 1
	e.w32(aM2, tmp)

	if int32(tmp) <= 0 {
		e.w32(aM2, 0)
		if int32(e.r32(aDerivedLimit)) <= 4 {
			e.w32(aTotal, 0)
			e.w32(aThresholdC, 4096)
			e.w32(aThresholdB, 8192)
			e.w32(aThresholdA, 16384)
		}
	}

	e.ladder()

	var saved1, saved2 uint32
	if int32(symbol) >= 0 {
		hp = e.r32(aModelHead + 4*symbol)
		ts = e.r32(hp)
		e.w32(hp, 0)
		saved1 = ts
		e.w32(aM3, e.r32(aM3)-ts)
	}
	nodeHd := e.r32(aNodeHd)
	if int32(symbol) != int32(nodeHd) && int32(nodeHd) >= 0 {
		hp = e.r32(aModelHead + 4*nodeHd)
		ts = e.r32(hp)
		e.w32(hp, 0)
		saved2 = ts
		e.w32(aM3, e.r32(aM3)-ts)
	}

	var nwalk, sum, totSave, clSh uint32
	if e.r32(aTotal) != 0 {
		ptr = aNodeBase
		wp = aFunnel
		trip := byte(e.r32(aTotal))
		retired := uint32(byte(e.r32(aTotal) >> 8))
		for {
			tmp = uint32(e.r8(wp + 4))
			if tmp == symbol {
				wp += 8
				retired++
				trip--
				if trip != 0 {
					continue
				}
				break
			}
			hp = e.r32(aSymPtr + 4*tmp)
			if hp == 0 {
				e.w32(aSymPtr+4*tmp, ptr)
				e.w8(aGeom, byte(tmp))
				e.w32(ptr+4, tmp)
				tmp = e.r32(wp)
				if int32(e.r32(aDerivedLimit)) >= 0x13 {
					tmp = ladderHi(tmp, e.r8(aCtxByte+e.r32(aGeom)))
				} else {
					tmp = ladderLo(tmp, e.r8(aCtxByte+e.r32(aGeom)))
				}
				tmp += e.r32(wp)
				tmp -= e.r32(aEvidenceDecay)
				e.w32(ptr, tmp)
				sum += tmp
				ptr += 8
			} else {
				tmp = e.r32(wp) - e.r32(aEvidenceDecay)
				e.w32(hp, e.r32(hp)+tmp)
				sum += tmp
			}
			wp += 8
			trip--
			if trip == 0 {
				break
			}
		}
		nwalk = (ptr - aNodeBase) >> 3
		if retired != 0 {
			e.w32(aTotal, e.r32(aTotal)-1)
		}
	}

	if nwalk != 0 {
		ts = uint32(uint64(sum) * uint64(e.r32(aTotal)))
		tmp = e.r32(aDerivedLimit)
		cnt = tmp >> 2
		tmp += cnt
		cnt = tmp
		tmp <<= 2
		tmp += cnt
		cnt = e.r32(aM2)
		cnt += cnt
		cnt += e.r32(aM2)
		tmp += cnt
		tmp >>= 3
		ptr = e.r32(aTotal) - nwalk

		pr := uint64(tmp) * uint64(ptr) * uint64(e.r32(aM3))
		tmp = uint32(pr >> 3)
		totSave = e.r32(aM3)
		ptr = tmp
		cnt = e.r32(aDepth) >> 5
		cnt = e.r32(aShifts + 4*cnt)
		ptr >>= cnt & 31
		tmp -= ptr
		cnt = ((0x30 - e.r32(aM2)) >> 3) - 4
		if int32(cnt) >= 0 {
			ptr >>= cnt & 31
		} else {
			ptr <<= uint32(-int32(cnt)) & 31
		}
		tmp += ptr
		ptr = uint32(-int32(log2Floor(tmp) - 0x1f))
		cnt = log2Floor(ts) + ptr
		clSh = cnt & 31

		v := uint64(tmp) << clSh
		if ts == 0 || (v/uint64(ts)) > 0xffffffff {
			e.err = errCorruptStream
			return 0
		}
		e.w32(aTotal, uint32(v/uint64(ts)))

		{
			p := e.r32(aM0)
			tmp = aSymPtr + 4*uint32(e.r8(p+aLane2))
			if e.r32(tmp) != 0 {
				tmp = e.r32(tmp)
				ts = e.r32(tmp)
				v := ((ts << 3) - ts) >> 2
				e.w32(tmp, v)
			}
		}
		{
			p := e.r32(aM1)
			tmp = aSymPtr + 4*uint32(e.r8(p+aLane3))
			if e.r32(tmp) != 0 {
				tmp = e.r32(tmp)
				ts = e.r32(tmp)
				v := ((ts << 1) + ts) >> 1
				e.w32(tmp, v)
			}
		}

		nlanes := byte(nwalk)
		wp = 61528
		ts = e.r32(aTotal)
		if e.r32(aThresholdD) >= 1737 {
			for {
				wp += 8
				tmp = uint32((uint64(e.r32(wp)) * uint64(ts)) >> clSh)
				e.w32(aM3, e.r32(aM3)+tmp)
				ptr = e.r32(wp + 4)
				hp = e.r32(aModelHead + 4*ptr)
				e.w32(aSymPtr+4*ptr, e.r32(aSymPtr+4*ptr)-wp)
				ptr = e.r32(hp)
				e.w32(wp, ptr)
				e.w32(hp, tmp+ptr)
				nlanes--
				if nlanes == 0 {
					break
				}
			}
		} else if e.r32(aLane) == 0 {
			for {
				wp += 8
				tmp = uint32((uint64(e.r32(wp)) * uint64(ts)) >> clSh)
				e.w32(aM3, e.r32(aM3)+tmp)
				ptr = e.r32(wp + 4)
				e.w8(aGeom, byte(ptr))
				hp = e.r32(aModelHead + 4*ptr)
				e.w32(aSymPtr+4*ptr, e.r32(aSymPtr+4*ptr)-wp)
				ptr = e.r32(hp)
				e.w32(wp, ptr)
				tmp += ptr
				ptr >>= 2
				tmp += ptr
				e.w32(aM3, e.r32(aM3)+ptr)
				ptr = uint32(e.r8(aCtxByte+e.r32(aGeom))) << 6
				tmp += ptr
				e.w32(aM3, e.r32(aM3)+ptr)
				e.w32(hp, tmp)
				nlanes--
				if nlanes == 0 {
					break
				}
			}
		} else {
			for {
				wp += 8
				tmp = uint32((uint64(e.r32(wp)) * uint64(ts)) >> clSh)
				e.w32(aM3, e.r32(aM3)+tmp)
				ptr = e.r32(wp + 4)
				e.w8(aGeom, byte(ptr))
				hp = e.r32(aModelHead + 4*ptr)
				e.w32(aSymPtr+4*ptr, e.r32(aSymPtr+4*ptr)-wp)
				ptr = e.r32(hp)
				e.w32(wp, ptr)
				tmp += ptr
				ptr = uint32(e.r8(aCtxByte+e.r32(aGeom))) << 6
				tmp += ptr
				e.w32(aM3, e.r32(aM3)+ptr)
				e.w32(hp, tmp)
				nlanes--
				if nlanes == 0 {
					break
				}
			}
		}
	}

	oldVal := *codepos
	coderRet := e.rangeStepDecode(e.r32(aM3), codepos, aModelCell)
	if e.err != nil {
		return 0
	}

	delta := *codepos - oldVal
	ev := delta << 8
	o := e.r32(aThresholdD)
	e.w32(aThresholdD, (((o<<8)+ev)-o)>>8)
	ev <<= 1
	o = e.r32(aThresholdC)
	e.w32(aThresholdC, (((o<<9)+ev)-o)>>9)
	ev <<= 1
	o = e.r32(aThresholdB)
	e.w32(aThresholdB, (((o<<10)+ev)-o)>>10)
	ev <<= 1
	o = e.r32(aThresholdA)
	e.w32(aThresholdA, (((o<<11)+ev)-o)>>11)

	if nwalk != 0 {
		e.w32(aM3, totSave)
		for i := uint32(0); i < nwalk; i++ {
			sy := e.r32(aNodeBase + 8*i + 4)
			w := e.r32(aNodeBase + 8*i)
			pt := e.r32(aModelHead + 4*sy)
			e.w32(pt, w)
		}
	}

	if int32(symbol) >= 0 {
		hp = e.r32(aModelHead + 4*symbol)
		e.w32(hp, saved1)
		e.w32(aM3, e.r32(aM3)+saved1)
	}
	nodeHd = e.r32(aNodeHd)
	if int32(symbol) != int32(nodeHd) && int32(nodeHd) >= 0 {
		hp = e.r32(aModelHead + 4*nodeHd)
		e.w32(hp, saved2)
		e.w32(aM3, e.r32(aM3)+saved2)
	}

	e.w8((textBitpos>>3)+aWalkPos, byte(coderRet))

	ctx := (e.r32(aGeom) & 0xffffff00) | uint32(byte(coderRet))
	cb := e.r8(aCtxByte + ctx)
	if cb != 0xff {
		e.w32(aLane, e.r32(aLane)+1)
		if cb == 0 {
			e.w32(aLane, 0)
		}
		e.w8(aCtxByte+ctx, cb+1)
	}

	{
		oldi := e.r32(aCtxIdx)
		ni := (oldi + 1) & 1023
		p := e.r32(aCtxBase) + 4*oldi
		oldsym := e.r32(p)
		e.w32(p, ctx)
		e.w32(aCtxIdx, ni)
		if int32(oldsym) >= 0 {
			oc := e.r8(aCtxByte + oldsym)
			if oc != 0 {
				e.w8(aCtxByte+oldsym, oc-1)
			}
		}
	}

	clk := e.r32(aClock) - 1
	e.w32(aClock, clk)
	if clk != 0 {
		oldi := e.r32(aEvIdx)
		ni := oldi + 1
		if ni == 363 {
			ni = 0
		}
		p := e.r32(aArena1) + 4*oldi
		oldsym := e.r32(p)
		e.w32(p, coderRet)
		e.w32(aEvIdx, ni)
		ch := e.r32(aModelHead + 4*coderRet)
		e.w32(ch, e.r32(ch)+0x10)
		if int32(oldsym) >= 0 {
			oh := e.r32(aModelHead + 4*oldsym)
			e.w32(oh, e.r32(oh)-0x10)
		} else {
			e.w32(aM3, e.r32(aM3)+0x10)
		}
	} else {
		e.w8(aClock, byte((e.r32(aThresholdD)>>8)&0xff)+1)
		e.siftDown(coderRet)
		oldi := e.r32(aEvIdx)
		ni := oldi + 1
		if ni == 363 {
			ni = 0
		}
		p := e.r32(aArena1) + 4*oldi
		oldsym := e.r32(p)
		e.w32(p, coderRet)
		e.w32(aEvIdx, ni)
		if int32(oldsym) >= 0 {
			e.siftUp(oldsym)
		} else {
			e.w32(aM3, e.r32(aM3)+0x10)
		}
	}
	return coderRet
}

func (e *engine) funnelEpilogue() {
	e.w32(aTotal, e.r32(aDepth))
	e.ctxAborted = true
}

func (e *engine) emitFunnelSlotEnc(buf, marker, value uint32, budget *uint32, stride uint32) uint32 {
	e.w32(buf, marker)
	e.w32(buf+stride, value)
	buf += 8
	*budget--
	if *budget == 0 {
		e.funnelEpilogue()
	}
	return buf
}

func (e *engine) collectLeafRowsEnc(node, buf, marker uint32, budget *uint32, stride uint32, depth int) uint32 {
	if e.ctxAborted || e.err != nil {
		return buf
	}
	if depth > 4096 {
		e.err = errCorruptStream
		return buf
	}
	n := node
	l := e.r32(n)
	if int32(l) <= 0 {
		buf = e.emitFunnelSlotEnc(buf, marker, l, budget, stride)
		if e.ctxAborted {
			return buf
		}
	} else {
		c := l
		l = e.r32(c)
		if int32(l) <= 0 {
			buf = e.emitFunnelSlotEnc(buf, marker, l, budget, stride)
			if e.ctxAborted {
				return buf
			}
			r := e.r32(c + stride)
			if int32(r) <= 0 {
				if int32(e.r32(c)) > int32(c) {
					buf = e.emitFunnelSlotEnc(buf, marker, r, budget, stride)
				}
				if e.ctxAborted {
					return buf
				}
			} else {
				buf = e.collectLeafRowsEnc(r, buf, marker, budget, stride, depth+1)
				if e.ctxAborted {
					return buf
				}
			}
		} else {
			buf = e.collectLeafRowsEnc(l, buf, marker, budget, stride, depth+1)
			if e.ctxAborted {
				return buf
			}
			r := e.r32(c + stride)
			if int32(r) <= 0 {
				if int32(e.r32(c)) > int32(c) {
					buf = e.emitFunnelSlotEnc(buf, marker, r, budget, stride)
				}
				if e.ctxAborted {
					return buf
				}
			} else {
				buf = e.collectLeafRowsEnc(r, buf, marker, budget, stride, depth+1)
				if e.ctxAborted {
					return buf
				}
			}
		}
	}
	r := e.r32(n + stride)
	if int32(r) <= 0 {
		if int32(e.r32(n)) > int32(n) {
			buf = e.emitFunnelSlotEnc(buf, marker, r, budget, stride)
		}
		return buf
	}
	c := r
	l = e.r32(c)
	if int32(l) <= 0 {
		buf = e.emitFunnelSlotEnc(buf, marker, l, budget, stride)
		if e.ctxAborted {
			return buf
		}
		r = e.r32(c + stride)
		if int32(r) <= 0 {
			if int32(e.r32(c)) > int32(c) {
				buf = e.emitFunnelSlotEnc(buf, marker, r, budget, stride)
			}
		} else {
			buf = e.collectLeafRowsEnc(r, buf, marker, budget, stride, depth+1)
		}
		return buf
	}
	buf = e.collectLeafRowsEnc(l, buf, marker, budget, stride, depth+1)
	if e.ctxAborted {
		return buf
	}
	r = e.r32(c + stride)
	if int32(r) <= 0 {
		if int32(e.r32(c)) > int32(c) {
			buf = e.emitFunnelSlotEnc(buf, marker, r, budget, stride)
		}
	} else {
		buf = e.collectLeafRowsEnc(r, buf, marker, budget, stride, depth+1)
	}
	return buf
}

func (e *engine) emitFunnelSlotDec(buf, marker, value uint32, budget *uint32, winBase uint32) uint32 {
	e.w32(buf+4, value)
	if uint32(e.r8(((0-value)>>3)+winBase)) == e.r32(aNodeHd) {
		return buf
	}
	e.w32(buf, marker)
	buf += 8
	*budget--
	if *budget == 0 {
		e.funnelEpilogue()
	}
	return buf
}

func (e *engine) collectLeafRowsDec(node, buf, marker uint32, budget *uint32, winBase uint32, depth int) uint32 {
	if e.ctxAborted || e.err != nil {
		return buf
	}
	if depth > 4096 {
		e.err = errCorruptStream
		return buf
	}
	n := node
	l := e.r32(n)
	if int32(l) <= 0 {
		buf = e.emitFunnelSlotDec(buf, marker, l, budget, winBase)
		if e.ctxAborted {
			return buf
		}
	} else {
		c := l
		l = e.r32(c)
		if int32(l) <= 0 {
			buf = e.emitFunnelSlotDec(buf, marker, l, budget, winBase)
			if e.ctxAborted {
				return buf
			}
			r := e.r32(c + 4)
			if int32(r) <= 0 {
				if int32(e.r32(c)) > int32(c) {
					buf = e.emitFunnelSlotDec(buf, marker, r, budget, winBase)
				}
				if e.ctxAborted {
					return buf
				}
			} else {
				buf = e.collectLeafRowsDec(r, buf, marker, budget, winBase, depth+1)
				if e.ctxAborted {
					return buf
				}
			}
		} else {
			buf = e.collectLeafRowsDec(l, buf, marker, budget, winBase, depth+1)
			if e.ctxAborted {
				return buf
			}
			r := e.r32(c + 4)
			if int32(r) <= 0 {
				if int32(e.r32(c)) > int32(c) {
					buf = e.emitFunnelSlotDec(buf, marker, r, budget, winBase)
				}
				if e.ctxAborted {
					return buf
				}
			} else {
				buf = e.collectLeafRowsDec(r, buf, marker, budget, winBase, depth+1)
				if e.ctxAborted {
					return buf
				}
			}
		}
	}
	r := e.r32(n + 4)
	if int32(r) <= 0 {
		if int32(e.r32(n)) > int32(n) {
			buf = e.emitFunnelSlotDec(buf, marker, r, budget, winBase)
		}
		return buf
	}
	c := r
	l = e.r32(c)
	if int32(l) <= 0 {
		buf = e.emitFunnelSlotDec(buf, marker, l, budget, winBase)
		if e.ctxAborted {
			return buf
		}
		r = e.r32(c + 4)
		if int32(r) <= 0 {
			if int32(e.r32(c)) > int32(c) {
				buf = e.emitFunnelSlotDec(buf, marker, r, budget, winBase)
			}
		} else {
			buf = e.collectLeafRowsDec(r, buf, marker, budget, winBase, depth+1)
		}
		return buf
	}
	buf = e.collectLeafRowsDec(l, buf, marker, budget, winBase, depth+1)
	if e.ctxAborted {
		return buf
	}
	r = e.r32(c + 4)
	if int32(r) <= 0 {
		if int32(e.r32(c)) > int32(c) {
			buf = e.emitFunnelSlotDec(buf, marker, r, budget, winBase)
		}
	} else {
		buf = e.collectLeafRowsDec(r, buf, marker, budget, winBase, depth+1)
	}
	return buf
}

func (e *engine) descend(node, bitpos uint32) (slot, val, budget uint32) {
	wcur := (bitpos >> 3) + aWalkPos - 1
	winb := e.r8(wcur)
	budget = bitpos
	nd := node
	done := false

	for int32(budget) > 0 {
		for step := uint32(1); step <= 8; step++ {
			bit := (winb >> 7) & 1
			winb <<= 1
			prev := nd
			off := uint32(4)
			if bit != 0 {
				off = 0
			}
			nd = e.r32(nd + off)
			if int32(nd) <= 0 {
				val = nd
				slot = prev + off
				budget -= step
				done = true
				break
			}
		}
		if done || e.err != nil {
			break
		}
		wcur--
		winb = e.r8(wcur)
		budget -= 8
	}
	if !done {
		val = e.r32(nd)
		slot = nd
	}
	return slot, val, budget
}

func (e *engine) trieRebuildFromBitmap() {
	var pos uint32
	for {
		pos += 8
		if pos >= e.r32(aOutPos) || e.err != nil {
			break
		}
		if !e.bitTest32(aArena, pos>>3) {
			continue
		}
		slot, val, budget := e.descend(aTrieStart, pos)
		reach := pos - budget
		lim := log2Floor(e.r32(aTrieCnt)+0x20) << 6
		if reach <= lim {
			if int32(val) <= 0 {
				root := e.r32(aRoot)
				neg := uint32(-int32(pos))
				e.w32(root, neg)
				e.w32(root+4, neg)
				e.w32(slot, root)
				e.w32(aRoot, root+8)
				e.w32(aTrieCnt, e.r32(aTrieCnt)+1)
				if int32(e.r32(slot^4)) > 0 {
					e.w32(aTailIdx, e.r32(aTailIdx)+1)
				}
			}
		} else {
			if int32(val) <= 0 && pos+val >= 2048 {
				e.w32(slot, uint32(-int32(pos)))
				e.w32(aTailIdx, e.r32(aTailIdx)+1)
			}
		}
	}
}

func (e *engine) trieInsertRange(runLen, textBitpos uint32) {
	cnt := log2Floor(runLen+(runLen>>1)+1) + 1
	if cnt > runLen {
		cnt = runLen
	}
	base := textBitpos
	scanleft := e.r32(aStartCur)
	slot := e.r32(aNodeCur)
	val := e.r32(aNodeLen)

	for {
		reach := base - scanleft
		lim := log2Floor(e.r32(aTrieCnt)+0x20) << 6
		if reach <= lim {
			if int32(val) <= 0 {
				ev := base >> 3
				e.btc32(aArena, ev)
				neg := uint32(-int32(ev << 3))
				root := e.r32(aRoot)
				e.w32(root, neg)
				e.w32(root+4, neg)
				e.w32(slot, root)
				e.w32(aRoot, root+8)
				e.w32(aTrieCnt, e.r32(aTrieCnt)+1)
				if int32(e.r32(slot^4)) > 0 {
					e.w32(aTailIdx, e.r32(aTailIdx)+1)
				}
			}
		} else {
			if int32(val) <= 0 && base+val >= 2048 {
				ev := base >> 3
				e.btc32(aArena, ev)
				neg := uint32(-int32(ev << 3))
				e.w32(slot, neg)
				e.w32(aTailIdx, e.r32(aTailIdx)+1)
			}
		}
		cnt--
		if cnt == 0 || e.err != nil {
			break
		}
		base += 8
		slot, val, scanleft = e.descend(aTrieStart, base)
	}
}

func (e *engine) walkFilter(value uint32) bool {
	return uint32(e.r8(((0-value)>>3)+aWalkPos)) == e.r32(aNodeHd)
}

func (e *engine) walk(root uint32, entryGe0, hasThreshUnwind, decSide bool) {
	node := root
	sstk := uint32(aWalkStack)

	cur := (e.r32(aSavePos) >> 3) + aWalkPos - 1
	e.w32(aStartCur, cur)
	winb := e.r8(cur)
	ent := e.r32(aSavePos)
	var length, chld uint32
	found := false

	for {
		if entryGe0 {
			if int32(ent) < 0 {
				break
			}
		} else {
			if ent == 0 {
				break
			}
		}
		for step := uint32(1); step <= 8; step++ {
			bit := (winb >> 7) & 1
			winb <<= 1
			if bit != 0 {
				chld = node
			} else {
				chld = node + 4
			}
			if sstk >= aSymPtr {
				e.err = errCorruptStream
				return
			}
			e.w32(sstk, chld)
			node = e.r32(chld)
			length = node
			if int32(node) <= 0 {
				ent -= step
				found = true
				break
			}
			sstk += 4
		}
		if found || e.err != nil {
			break
		}
		cur = e.r32(aStartCur) - 1
		e.w32(aStartCur, cur)
		winb = e.r8(cur)
		ent -= 8
	}
	if !found {
		length = e.r32(node)
		chld = node
		e.w32(sstk, node)
	}

	e.w32(aNodeCur, chld)
	if length == e.r32(chld^4) && sstk != aWalkStack {
		sstk -= 4
	}
	e.w32(aWStk, ((sstk-aWalkStack)>>2)+1)
	e.w32(aStartCur, ent)
	e.w32(aNodeLen, length)
	e.w32(aDerivedLimit, 0)
	if hasThreshUnwind && e.r32(aThresholdC) > 4094 {
		e.ctxAborted = true
	}
	if e.ctxAborted || e.err != nil {
		return
	}

	if int32(e.r32(aWStk)-e.r32(aWalkBase)) > 0 {
		num := (e.r32(aWStk) - e.r32(aWalkBase)) << 4
		tail := e.r32(aTailIdx)
		raw := (tail << 3) - tail + e.r32(aTrieCnt)
		den := log2Floor(raw)
		if den == 0 {
			e.err = errCorruptStream
			return
		}
		e.w32(aDerivedLimit, num/den)
		b := e.r32(aWalkBase)
		wstk := e.r32(aWStk)
		b = b + b + wstk + (wstk >> 3)
		e.w32(aWalkBase, b>>2)
	}

	if int32(e.r32(aNodeLen)) <= 0 && e.r32(aWalkBase) < e.r32(aWStk) {
		if !(decSide && e.walkFilter(e.r32(aNodeLen))) {
			k := e.r32(aWStk) - e.r32(aWalkBase)
			sh := e.r32(aWalkSh) & 31
			e.w32(aFunnel+4, e.r32(aNodeLen))
			e.w32(aFunnel, k<<sh)
			e.w32(aWalkSh, e.r32(aWalkSh)-1)
			e.w32(aTotal, e.r32(aTotal)+1)
		}
	}

	for e.r32(aWStk) > e.r32(aWalkBase) {
		child := e.r32(sstk)
		right := e.r32(child ^ 4)
		sstk -= 4
		n := e.r32(aTotal)
		if int32(right) <= 0 {
			if !(decSide && e.walkFilter(right)) {
				k := e.r32(aWStk) - e.r32(aWalkBase)
				e.w32(aFunnel+8*n, k<<(e.r32(aWalkSh)&31))
				e.w32(aFunnel+4+8*n, right)
				n++
				e.w32(aTotal, n)
				if n == e.r32(aDepth) {
					e.ctxAborted = true
				}
				if e.ctxAborted {
					return
				}
			}
			e.w32(aWStk, e.r32(aWStk)-1)
			continue
		}

		k := e.r32(aWStk) - e.r32(aWalkBase)
		budget := e.r32(aDepth) - n
		sh := e.r32(aWalkSh)
		if sh != 0 {
			e.w32(aWalkSh, sh-1)
			k <<= (sh >> 1) & 31
		}
		var endPtr uint32
		if decSide {
			endPtr = e.collectLeafRowsDec(right, aFunnel+8*n, k, &budget, aWalkPos, 0)
		} else {
			endPtr = e.collectLeafRowsEnc(right, aFunnel+8*n, k, &budget, 4, 0)
		}
		e.w32(aTotal, (endPtr-aFunnel)>>3)
		if e.ctxAborted || e.err != nil {
			return
		}
		e.w32(aWStk, e.r32(aWStk)-1)
	}
}

func (e *engine) ctxDecode(codepos *uint32, symbolOut *uint32, textBitpos uint32) uint32 {
	d := textBitpos >> 3
	if d != 0 {
		e.w32(aGeom, uint32(e.r8((d-1)+aWalkPos))<<8)
	} else {
		e.w32(aGeom, 0)
	}

	nlanes := e.r32(aTotal)
	nch := uint32(byte(nlanes))
	if nlanes == 0 {
		*symbolOut = 0xffffffff
		e.w32(aDerivedLimit, 0)
		e.w32(aLane, 0)
		e.w32(aFlagA, 0)
		return 0
	}

	unit := e.r32(aSlot)
	baseSaved := unit
	e.w32(aOutBuf, e.r32(aOutBuf)-unit)
	den := (e.r32(aM2) >> 2) + e.r32(aDerivedLimit) + e.r32(aLane)*9 + 1
	den += den >> 4
	if den == 0 {
		e.err = errCorruptStream
		return 0
	}
	unit = (unit * 5) / den
	e.w32(aSlot, unit)
	e.w32(aOutBuf, e.r32(aOutBuf)+unit)

	limit := uint32(0xff)
	headp := e.r32(aFunnel + 4)
	headp = uint32(int32(0-headp)>>3) + aWalkPos
	cur := (textBitpos >> 3) + aWalkPos
	e.w32(aWCur, cur)
	if dd := cur - headp; dd < limit {
		limit = dd
	}
	if dd := e.r32(aWend) - cur; dd < limit {
		limit = dd
	}

	matches := uint32(0)
	headByte := e.r8(headp)
	e.w32(aFunnel+4, uint32(headByte))
	if e.r8(e.r32(aM0)+aLane2) == headByte {
		matches++
		if e.r8(e.r32(aM1)+aLane2) == headByte {
			matches++
		}
	}

	var acc uint32
	freelist := uint32(aNodeBase)
	for i := uint32(1); i < nch; i++ {
		lane := aFunnel + 8*i
		sym := e.r32(lane + 4)
		other := ((0 - sym) >> 3) + aWalkPos
		hb := e.r8(headp)
		ob := e.r8(other)
		firstMismatch := ob != hb

		e.w32(lane+4, (headp & ^uint32(0xff))|uint32(ob))
		cmpLen := limit
		if headp <= other {
			dd := e.r32(aWCur) - other
			if cmpLen >= dd {
				cmpLen = dd
			}
		}
		rem := cmpLen
		var mlen uint32
		if rem > 0 {
			for {
				var k uint32
				for k = 1; k <= 5; k++ {
					rem--
					if rem == 0 {
						break
					}
					if e.r8(headp+mlen+k) != e.r8(other+mlen+k) {
						break
					}
				}
				if k <= 5 {
					break
				}
				mlen += 5
			}
		}
		mlen = cmpLen - rem

		var idx8 uint32
		if !firstMismatch {
			idx8 = uint32(byte(mlen))
		}
		node := e.r32(aSymPtr + 4*idx8)
		if node != 0 {
			w := e.r32(lane) - e.r32(aEvidenceDecay)
			e.w32(node, e.r32(node)+w)
			acc += w
		} else {
			e.w32(aSymPtr+4*idx8, freelist)
			e.w32(freelist+4, idx8)
			w := (((nch - i) & 0xff) >> 1) + e.r32(lane) - e.r32(aEvidenceDecay)
			e.w32(freelist, w)
			acc += w
			freelist += 8
		}
	}

	laneDW := (freelist - aNodeBase) >> 3
	var totalSaved uint32
	if laneDW != 0 {
		node := e.r32(aSymPtr)
		if node != 0 {
			ev := e.r32(aFlagA) >> log2Floor(((0-(e.r32(aM2)-0x30))>>3)+1)
			v := e.r32(node)
			if matches != 0 {
				ev = e.r32(aFlagA)
				v = (v*3)/4 + 1
				if matches != 1 {
					v = (v*7)/8 + 1
				}
			}
			v += v >> log2Floor(ev+1)
			e.w32(node, v)
			e.w8(aGeom, e.r8(aFunnel+4))
			age := e.r8(e.r32(aFunnel+4) + aCtxByte)
			switch age {
			case 0:
				e.w32(node, e.r32(node)+(v>>9))
			case 1:
				e.w32(node, e.r32(node)-(v>>5))
			case 2:
				t2 := v >> 3
				nv := e.r32(node) - t2
				t2 >>= 2
				e.w32(node, nv-t2)
			case 3, 4, 5:
				t2 := v >> 3
				nv := e.r32(node) - t2
				t2 >>= 1
				e.w32(node, nv-t2)
			default:
				e.w32(node, e.r32(node)-(v>>2))
			}
		}

		totalSaved = e.r32(aOutBuf)
		tot := totalSaved
		sz := e.r32(aThresholdD)
		num := tot * 4
		if sz < 1100 {
			num += tot + tot
		}
		if sz < 900 {
			num += tot + tot + tot
		}
		div := e.r32(aFlagA) + 1935 - sz
		m := (sz >> 6) + (e.r32(aDerivedLimit) << 2) + e.r32(aTotal)
		q := div/8 + 1
		if q == 0 || acc == 0 {
			e.err = errCorruptStream
			return 0
		}
		tot = uint32(uint64(num)*uint64(m)) / q
		sh := log2Floor(acc) + 6
		q0 := uint32((uint64(tot) << sh) / uint64(acc))

		for i := uint32(0); i < laneDW; i++ {
			ri := aNodeBase + 8*i
			qw := uint32((uint64(e.r32(ri)) * uint64(q0)) >> sh)
			qw += e.r32(aDerivedLimit)
			e.w32(aOutBuf, e.r32(aOutBuf)+qw)
			idx := e.r32(ri + 4)
			dst := idx*8 + aSlot
			e.w32(aSymPtr+4*idx, e.r32(aSymPtr+4*idx)-ri)
			old := e.r32(dst)
			e.w32(ri, old)
			e.w32(dst, qw+old)
		}
	}

	weight := e.r32(aOutBuf)
	if limit < 0xff {
		dd := 0xff - limit
		p := aSlot + 8 + 8*limit
		for i := uint32(0); i < dd; i++ {
			weight -= e.r32(p)
			p += 8
		}
	}

	n := e.r32(aWCur)
	h := headp
	cnt := limit
	coderRet := e.rangeStepDecode(weight, codepos, aSlot)
	if e.err != nil {
		return 0
	}
	rem := coderRet
	for {
		symb := uint32(e.r8(h))
		rem--
		if int32(rem) < 0 {
			*symbolOut = symb
			break
		}
		e.w8(n, byte(symb))
		n++
		h++
		cnt--
		if cnt == 0 {
			*symbolOut = 0xffffffff
			break
		}
	}

	a := e.r32(aFlagA)
	e.w32(aFlagA, (a*63+(coderRet<<7))>>6)

	if laneDW != 0 {
		p := uint32(aNodeBase)
		e.w32(aOutBuf, totalSaved)
		for i := uint32(0); i < laneDW; i++ {
			e.w32(aSlot+8*e.r32(p+4), e.r32(p))
			p += 8
		}
	}

	e.w32(aOutBuf, e.r32(aOutBuf)-e.r32(aSlot)+baseSaved)
	e.w32(aSlot, baseSaved)
	e.w16(coderRet*8+aSlot, e.r16(coderRet*8+aSlot)+5)
	idx := e.r32(aRingP)
	e.w32(aRingP, (idx+1)&4095)
	slotp := e.r32(aArena2) + idx*4
	old := e.r32(slotp)
	e.w32(slotp, coderRet)
	if int32(old) < 0 {
		e.w32(aOutBuf, e.r32(aOutBuf)+5)
	} else {
		e.w16(old*8+aSlot, e.r16(old*8+aSlot)-5)
	}
	return coderRet
}

func (e *engine) mainLoop(codepos *uint32, textBitpos uint32) uint32 {
	sym0 := uint32(0xffffffff)
	var outbits uint32
	acc := *codepos

	for {
		if e.err != nil {
			return textBitpos
		}
		if e.ctxAborted {
			e.ctxAborted = false
			continue
		}
		if textBitpos >= e.r32(aBitLim) {
			*codepos = acc
			e.w32(aLoTot, e.r32(aLoTot)+(outbits<<3))
			return textBitpos
		}

		e.w32(aNodeHd, sym0)
		e.w32(aSavePos, textBitpos)
		e.w32(aWalk, 0)
		e.w32(aTotal, 0)
		e.w32(aEvidenceDecay, 0)
		e.w32(aWalkSh, 4)
		e.w32(aWalkBase, uint32((uint64(log2Floor(e.r32(aTailIdx)+4))*276)>>9))

		if int32(sym0) >= 0 {
			e.walk(aTrieStart, true, false, true)
		} else {
			e.walk(aTrieStart, false, true, false)
		}
		if e.err != nil {
			return textBitpos
		}

		n := e.r32(aTotal)
		if int32(n-1) > 0 {
			e.w32(aEvidenceDecay, e.r32(aFunnel+8*(n-1))>>2)
		}
		if int32(n) >= 2 {
			wp := uint32(aFunnel + 8)
			rem := n - 1
			for e.r32(aFunnel) == e.r32(wp) {
				b := e.r32(aFunnel + 4)
				c := e.r32(wp + 4)
				if !(int32(b) < int32(c)) {
					e.w32(aFunnel+4, c)
					e.w32(wp+4, b)
				}
				wp += 8
				rem--
				if rem == 0 {
					break
				}
			}
		}

		matchLen := e.ctxDecode(&acc, &sym0, textBitpos)
		if e.err != nil {
			return textBitpos
		}
		if matchLen != 0 {
			lit := e.r8((textBitpos >> 3) + aWalkPos)
			e.w8(e.r32(aM0)+aLane2, lit)
			e.w8(e.r32(aM1)+aLane3, lit)
			if int32(sym0) >= 0 || e.r32(aDerivedLimit) < 0x2a {
				e.trieInsertRange(matchLen, textBitpos)
			}
			outbits += matchLen
			textBitpos += matchLen << 3
		} else {
			sym := byte(e.processSymbol(sym0, &acc, textBitpos))
			if e.err != nil {
				return textBitpos
			}
			e.w8(e.r32(aM0)+aLane2, sym)
			e.w8(e.r32(aM1)+aLane3, sym)

			if int32(e.r32(aNodeLen)) <= 0 {
				reach := uint32(-int32(e.r32(aStartCur) - textBitpos))
				lim := log2Floor(e.r32(aTrieCnt)+0x20) << 6
				nodeOff := e.r32(aNodeCur)
				if reach > lim {
					if textBitpos+e.r32(aNodeLen) >= 2048 {
						ev := textBitpos >> 3
						e.btc32(aArena, ev)
						e.w32(nodeOff, uint32(-int32(ev<<3)))
						e.w32(aTailIdx, e.r32(aTailIdx)+1)
					}
				} else {
					ev := textBitpos >> 3
					e.btc32(aArena, ev)
					neg := uint32(-int32(ev << 3))
					root := e.r32(aRoot)
					e.w32(root, neg)
					e.w32(root+4, neg)
					e.w32(nodeOff, root)
					e.w32(aRoot, root+8)
					e.w32(aTrieCnt, e.r32(aTrieCnt)+1)
					if int32(e.r32(nodeOff^4)) > 0 {
						e.w32(aTailIdx, e.r32(aTailIdx)+1)
					}
				}
			}
			sym0 = 0xffffffff
			if textBitpos < e.r32(aBitLim) {
				textBitpos += 8
				outbits++
			}
		}

		ev := textBitpos >> 3
		v := uint32(e.r8(ev + aWalkPos - 1))
		e.w32(aM0, v)
		if ev-1 != 0 {
			v = uint32(e.r8((ev - 1) + aWalkPos - 1))
		}
		e.w32(aM1, v)

		if acc >= 65536 {
			acc = e.codeChunkTransfer(acc)
			e.w32(aLoCnt, e.r32(aLoCnt)+65536)
		}
		if uint64(e.r32(aLoCnt))+uint64(acc) > uint64(len(e.in))*8+256 {
			e.err = errCorruptStream
			return textBitpos
		}
	}
}

func (e *engine) sessionInit(fileSize uint32, firstPass bool) {
	e.w32(aM3, 2048)
	for i := uint32(0); i < 256; i++ {
		e.w32(aModelCell+8*i, 8)
		e.w32(aModelCell+8*i+4, i)
		e.w32(aModelHead+4*i, aModelCell+8*i)
	}
	e.w32(aOutBuf, 256)
	for i := uint32(0); i < 256; i++ {
		e.w32(aSlot+8*i, 1)
		e.w32(aSlot+8*i+4, i)
	}

	e.fillFF(e.r32(aArena1), 1452)
	e.fillFF(e.r32(aArena3), 4096)
	e.fillFF(e.r32(aArena2), 16384)
	v := e.zeroDwords(aCtxByte, 16384)
	e.w32(aEvIdx, v)
	e.w32(aRingP, v)
	e.w32(aCtxIdx, v)

	for i, c := range seed200Config {
		for k := uint32(0); k < c; k++ {
			e.lengthModelUpdate(uint32(i))
		}
	}

	e.w32(aRangeHigh, 0xffffffff)
	v = e.zeroDwords(aSymPtr, 256)
	e.w32(aRangeLow, v)
	e.w32(aRenormCount, v)
	e.w32(aLoTot, v)
	e.w32(aLoCnt, v)
	e.w32(aThresholdD, 1280)
	e.w32(aThresholdC, 3072)
	e.w32(aThresholdB, 7168)
	e.w32(aThresholdA, 16384)
	e.w32(aFlagA, 0)

	if fileSize > 1671168 {
		e.w32(aBitLim, 13369344)
		e.w32(aWend, aTrieStart)
	} else if firstPass {
		e.w32(aBitLim, (fileSize+256)<<3)
		e.w32(aWend, fileSize+92144)
	} else {
		e.w32(aBitLim, fileSize<<3)
		e.w32(aWend, fileSize+91888)
	}

	rb := e.r32(aBitLim) >> 2
	if rb >= 8208 {
		rb = 8208
	}
	e.streamRead(aBitBuf, rb)

	e.zeroDwords(aTrieClr, 52224)
	e.w32(aTrieNext, 0)
	e.w32(aTrieStart, 0)
	e.w32(aOutPos, 0)
	e.w32(aRoot, aTrieBody)
	e.w32(aTrieCnt, 1)
	e.w32(aClock, 1)
	e.w32(aTailIdx, 1)
	e.w32(aModelOrder, 8)

	v = e.zeroDwords(aLane2, 0x40)
	e.w32(aM0, v)
	e.w32(aM1, v)
	e.w32(aLane, v)
	e.w32(aM2, v)
	e.zeroDwords(aLane3, 0x40)
}

func (e *engine) decode(payload []byte, fileSize, fmtCode uint32, firstPass bool) ([]byte, error) {
	e.reset()
	e.in = payload
	capHint := int(fileSize)
	if capHint > 1<<20 {
		capHint = 1 << 20
	}
	e.out = make([]byte, 0, capHint)

	// Install shift table and format/depth gate cells.
	for i, s := range seed200Shifts {
		e.w32(aShifts+4*uint32(i), s)
	}
	e.w32(aMode, 0)
	e.w32(aFmt, fmtCode)
	e.w32(aDepth, depthOfFormat(fmtCode))

	e.w32(aArena1, 68704)
	e.w32(aArena3, 70156)
	e.w32(aArena2, 74252)

	e.sessionInit(fileSize, firstPass)
	if e.err != nil {
		return nil, e.err
	}

	e.w32(aOutEnd, e.r32(aOutPos))
	e.w32(aWritePos, (e.r32(aOutPos)>>3)+aWalkPos)
	var outbits uint32

	for {
		if e.r32(aOutPos) == e.r32(aBitLim) {
			break
		}
		e.w32(aOutPos, e.mainLoop(&outbits, e.r32(aOutPos)))
		if e.err != nil {
			return nil, e.err
		}
		if (e.r32(aLoTot) >> 3) >= fileSize {
			break
		}

		wp := e.r32(aWritePos)
		if wp == aWalkPos {
			e.streamWrite(wp, 417792)
		} else if wp < 509680 {
			e.streamWrite(wp, 509680-wp)
		}
		e.w32(aWritePos, e.r32(aWritePos)+4294549504) // -417792
		if e.r32(aWritePos) < aWalkPos || int32(e.r32(aWritePos)) < 0 {
			e.w32(aWritePos, aWalkPos)
		}
		e.copyDwords(aWalkPos, 509680, 313344)
		e.copyDwords(aTrieClr, 15184624, 39168)
		e.zeroDwords(15289072, 13056)
		e.w32(aTrieNext, 0)
		e.w32(aTrieStart, 0)
		e.w32(aRoot, aTrieBody)
		e.w32(aTrieCnt, 1)
		e.w32(aOutPos, 10027008)
		e.trieRebuildFromBitmap()
		if e.err != nil {
			return nil, e.err
		}

		if (fileSize - (e.r32(aLoTot) >> 3)) >= 417792 {
			continue
		}
		bl := fileSize + 1253376 - (e.r32(aLoTot) >> 3)
		e.w32(aWend, bl+aWalkPos)
		e.w32(aBitLim, bl<<3)
	}

	_ = e.rangeRenormalize(outbits)
	src := e.r32(aWritePos)
	end := (e.r32(aOutPos) >> 3) + aWalkPos
	if end < src {
		return nil, errCorruptStream
	}
	e.streamWrite(src, end-src)
	if e.err != nil {
		return nil, e.err
	}
	return e.out, nil
}
