package sqx

import (
	"encoding/binary"
	"errors"
)

// Pure-Go PPMd8 (variant H / I) decoder tailored for SQX method 6
// (Subbotin range coder with 32-bit byte-swapped word reads and SQX startup tables).

const (
	ppmd8MinOrder   = 2
	ppmd8MaxOrder   = 16
	ppmdIntBits     = 7
	ppmdPeriodBits  = 7
	ppmdBinScale    = 1 << (ppmdIntBits + ppmdPeriodBits) // 16384
	ppmdN1          = 4
	ppmdN2          = 4
	ppmdN3          = 4
	ppmdN4          = (128 + 3 - 1*ppmdN1 - 2*ppmdN2 - 3*ppmdN3) / 4 // 26
	ppmdNumIndexes  = ppmdN1 + ppmdN2 + ppmdN3 + ppmdN4              // 38
	ppmd8UnitSize   = 12
	ppmd8MaxFreq    = 124
	ppmdEmptyNode   = 0xFFFFFFFF
	ppmdTop         = uint32(1) << 24
	ppmdSQXBot      = uint32(0x10000)
)

var (
	ppmd8ExpEscape  = [16]byte{25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2}
	ppmdInitBinEsc  = [8]uint16{0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051}
	ppmdSQXBinDiv   = [25]uint8{2, 3, 4, 5, 6, 7, 9, 12, 16, 21, 27, 34, 42, 51, 61, 72, 84, 97, 111, 126, 142, 159, 177, 196, 216}
	ppmdSQXSeeBase  = [24]uint8{1, 2, 3, 5, 8, 12, 17, 23, 30, 38, 47, 57, 68, 80, 93, 107, 122, 138, 155, 173, 192, 212, 233, 255}
)

type ppmdSee struct {
	summ  uint16
	shift uint8
	count uint8
}

func (s *ppmdSee) update() {
	if s.shift < ppmdPeriodBits {
		s.count--
		if s.count == 0 {
			s.summ <<= 1
			s.count = uint8(3 << s.shift)
			s.shift++
		}
	}
}

type ppmdStateVal struct {
	sym  byte
	freq byte
	succ uint32
}

type ppmd8 struct {
	minCtx      uint32
	maxCtx      uint32
	foundState  uint32
	orderFall   uint32
	initEsc     uint32
	prevSuccess uint32
	maxOrder    uint32
	runLength   int32
	initRL      int32

	size       uint32
	glueCount  uint32
	base       []byte
	loUnit     uint32
	hiUnit     uint32
	text       uint32
	unitsStart uint32
	alignOff   uint32

	rng  uint32
	code uint32
	low  uint32

	indx2Units [ppmdNumIndexes]uint8
	units2Indx [128]uint8
	freeList   [ppmdNumIndexes]uint32
	stamps     [ppmdNumIndexes]uint32

	ns2bsIndx [256]uint8
	ns2Indx   [260]uint8
	dummySee  ppmdSee
	see       [24][32]ppmdSee
	binSumm   [25][64]uint16
}

func (p *ppmd8) construct() {
	*p = ppmd8{}
	k := 0
	for i := 0; i < ppmdNumIndexes; i++ {
		step := (i >> 2) + 1
		if i >= 12 {
			step = 4
		}
		for step > 0 {
			p.units2Indx[k] = uint8(i)
			k++
			step--
		}
		p.indx2Units[i] = uint8(k)
	}
	p.ns2bsIndx[0] = 0 << 1
	p.ns2bsIndx[1] = 1 << 1
	for i := 2; i < 11; i++ {
		p.ns2bsIndx[i] = 2 << 1
	}
	for i := 11; i < 256; i++ {
		p.ns2bsIndx[i] = 3 << 1
	}
	for i := 0; i < 5; i++ {
		p.ns2Indx[i] = uint8(i)
	}
	m := 5
	step := 1
	for i := 5; i < 260; i++ {
		p.ns2Indx[i] = uint8(m)
		step--
		if step == 0 {
			m++
			step = m - 4
		}
	}
}

func (p *ppmd8) alloc(size uint32) {
	if p.base == nil || p.size != size {
		p.alignOff = 4 - (size & 3)
		p.base = make([]byte, p.alignOff+size)
		p.size = size
	}
}

// Context layout (12 bytes):
// +0: NumStats (u8), +1: Flags (u8), +2: SummFreq (u16), +4: Stats (u32), +8: Suffix (u32)
// OneState overlaps +2..+7 (Symbol, Freq, SuccLow, SuccHigh).
func (p *ppmd8) ctxNumStats(c uint32) uint8       { return p.base[c] }
func (p *ppmd8) setCtxNumStats(c uint32, v uint8) { p.base[c] = v }
func (p *ppmd8) ctxFlags(c uint32) uint8          { return p.base[c+1] }
func (p *ppmd8) setCtxFlags(c uint32, v uint8)    { p.base[c+1] = v }
func (p *ppmd8) ctxSummFreq(c uint32) uint16      { return binary.LittleEndian.Uint16(p.base[c+2 : c+4]) }
func (p *ppmd8) setCtxSummFreq(c uint32, v uint16) {
	binary.LittleEndian.PutUint16(p.base[c+2:c+4], v)
}
func (p *ppmd8) ctxStats(c uint32) uint32       { return binary.LittleEndian.Uint32(p.base[c+4 : c+8]) }
func (p *ppmd8) setCtxStats(c uint32, v uint32) { binary.LittleEndian.PutUint32(p.base[c+4:c+8], v) }
func (p *ppmd8) ctxSuffix(c uint32) uint32      { return binary.LittleEndian.Uint32(p.base[c+8 : c+12]) }
func (p *ppmd8) setCtxSuffix(c uint32, v uint32) {
	binary.LittleEndian.PutUint32(p.base[c+8:c+12], v)
}
func oneState(c uint32) uint32 { return c + 2 }

// State layout (6 bytes): +0 Symbol (u8), +1 Freq (u8), +2 Successor (u32 LE).
func (p *ppmd8) stSym(s uint32) byte         { return p.base[s] }
func (p *ppmd8) setStSym(s uint32, v byte)   { p.base[s] = v }
func (p *ppmd8) stFreq(s uint32) uint8       { return p.base[s+1] }
func (p *ppmd8) setStFreq(s uint32, v uint8) { p.base[s+1] = v }
func (p *ppmd8) stSucc(s uint32) uint32      { return binary.LittleEndian.Uint32(p.base[s+2 : s+6]) }
func (p *ppmd8) setStSucc(s uint32, v uint32) {
	binary.LittleEndian.PutUint32(p.base[s+2:s+6], v)
}
func (p *ppmd8) readState(s uint32) ppmdStateVal {
	return ppmdStateVal{
		sym:  p.base[s],
		freq: p.base[s+1],
		succ: binary.LittleEndian.Uint32(p.base[s+2 : s+6]),
	}
}
func (p *ppmd8) writeState(s uint32, v ppmdStateVal) {
	p.base[s] = v.sym
	p.base[s+1] = v.freq
	binary.LittleEndian.PutUint32(p.base[s+2:s+6], v.succ)
}
func (p *ppmd8) copyState(dst, src uint32) {
	copy(p.base[dst:dst+6], p.base[src:src+6])
}
func (p *ppmd8) swapStates(a, b uint32) {
	var tmp [6]byte
	copy(tmp[:], p.base[a:a+6])
	copy(p.base[a:a+6], p.base[b:b+6])
	copy(p.base[b:b+6], tmp[:])
}

// Node layout (12 bytes): +0 Stamp (u32), +4 Next (u32), +8 NU (u32).
func (p *ppmd8) nodeStamp(n uint32) uint32       { return binary.LittleEndian.Uint32(p.base[n : n+4]) }
func (p *ppmd8) setNodeStamp(n uint32, v uint32) { binary.LittleEndian.PutUint32(p.base[n:n+4], v) }
func (p *ppmd8) nodeNext(n uint32) uint32        { return binary.LittleEndian.Uint32(p.base[n+4 : n+8]) }
func (p *ppmd8) setNodeNext(n uint32, v uint32)  { binary.LittleEndian.PutUint32(p.base[n+4:n+8], v) }
func (p *ppmd8) nodeNU(n uint32) uint32          { return binary.LittleEndian.Uint32(p.base[n+8 : n+12]) }
func (p *ppmd8) setNodeNU(n uint32, v uint32)    { binary.LittleEndian.PutUint32(p.base[n+8:n+12], v) }

func u2b(nu uint32) uint32 { return nu * ppmd8UnitSize }
func (p *ppmd8) u2i(nu uint32) uint32 { return uint32(p.units2Indx[nu-1]) }
func (p *ppmd8) i2u(idx uint32) uint32 { return uint32(p.indx2Units[idx]) }

func (p *ppmd8) insertNode(node, indx uint32) {
	p.setNodeStamp(node, ppmdEmptyNode)
	p.setNodeNext(node, p.freeList[indx])
	p.setNodeNU(node, p.i2u(indx))
	p.freeList[indx] = node
	p.stamps[indx]++
}

func (p *ppmd8) removeNode(indx uint32) uint32 {
	node := p.freeList[indx]
	p.freeList[indx] = p.nodeNext(node)
	p.stamps[indx]--
	return node
}

func (p *ppmd8) splitBlock(ptr, oldIndx, newIndx uint32) {
	nu := p.i2u(oldIndx) - p.i2u(newIndx)
	ptr += u2b(p.i2u(newIndx))
	i := p.u2i(nu)
	if p.i2u(i) != nu {
		i--
		k := p.i2u(i)
		p.insertNode(ptr+u2b(k), nu-k-1)
	}
	p.insertNode(ptr, i)
}

func (p *ppmd8) glueFreeBlocks() {
	var head uint32
	prevNode := uint32(0) // 0 means prev points to head

	p.glueCount = 1 << 13
	p.stamps = [ppmdNumIndexes]uint32{}

	if p.loUnit != p.hiUnit {
		p.setNodeStamp(p.loUnit, 0)
	}

	for i := uint32(0); i < ppmdNumIndexes; i++ {
		next := p.freeList[i]
		p.freeList[i] = 0
		for next != 0 {
			nu := p.nodeNU(next)
			if nu != 0 {
				if prevNode == 0 {
					head = next
				} else {
					p.setNodeNext(prevNode, next)
				}
				prevNode = next
				for {
					node2 := next + u2b(nu)
					if p.nodeStamp(node2) != ppmdEmptyNode {
						break
					}
					nu += p.nodeNU(node2)
					p.setNodeNU(next, nu)
					p.setNodeNU(node2, 0)
				}
			}
			next = p.nodeNext(next)
		}
	}
	if prevNode == 0 {
		head = 0
	} else {
		p.setNodeNext(prevNode, 0)
	}

	for head != 0 {
		node := head
		head = p.nodeNext(node)
		nu := p.nodeNU(node)
		if nu == 0 {
			continue
		}
		for nu > 128 {
			p.insertNode(node, ppmdNumIndexes-1)
			nu -= 128
			node += u2b(128)
		}
		i := p.u2i(nu)
		if p.i2u(i) != nu {
			i--
			k := p.i2u(i)
			p.insertNode(node+u2b(k), nu-k-1)
		}
		p.insertNode(node, i)
	}
}

func (p *ppmd8) allocUnitsRare(indx uint32) uint32 {
	if p.glueCount == 0 {
		p.glueFreeBlocks()
		if p.freeList[indx] != 0 {
			return p.removeNode(indx)
		}
	}
	i := indx
	for {
		i++
		if i == ppmdNumIndexes {
			numBytes := u2b(p.i2u(indx))
			p.glueCount--
			if p.unitsStart-p.text > numBytes {
				p.unitsStart -= numBytes
				return p.unitsStart
			}
			return 0
		}
		if p.freeList[i] != 0 {
			break
		}
	}
	ret := p.removeNode(i)
	p.splitBlock(ret, i, indx)
	return ret
}

func (p *ppmd8) allocUnits(indx uint32) uint32 {
	if p.freeList[indx] != 0 {
		return p.removeNode(indx)
	}
	numBytes := u2b(p.i2u(indx))
	if numBytes <= p.hiUnit-p.loUnit {
		ret := p.loUnit
		p.loUnit += numBytes
		return ret
	}
	return p.allocUnitsRare(indx)
}

func (p *ppmd8) shrinkUnits(oldPtr, oldNU, newNU uint32) uint32 {
	i0 := p.u2i(oldNU)
	i1 := p.u2i(newNU)
	if i0 == i1 {
		return oldPtr
	}
	if p.freeList[i1] != 0 {
		ptr := p.removeNode(i1)
		copy(p.base[ptr:ptr+u2b(newNU)], p.base[oldPtr:oldPtr+u2b(newNU)])
		p.insertNode(oldPtr, i0)
		return ptr
	}
	p.splitBlock(oldPtr, i0, i1)
	return oldPtr
}

func (p *ppmd8) specialFreeUnit(ptr uint32) {
	if ptr != p.unitsStart {
		p.insertNode(ptr, 0)
	} else {
		p.unitsStart += ppmd8UnitSize
	}
}

func (p *ppmd8) restartModel() {
	p.freeList = [ppmdNumIndexes]uint32{}
	p.stamps = [ppmdNumIndexes]uint32{}
	p.text = p.alignOff
	p.hiUnit = p.text + p.size
	p.loUnit = p.hiUnit - (p.size/8/ppmd8UnitSize)*7*ppmd8UnitSize
	p.unitsStart = p.loUnit
	p.glueCount = 0

	p.orderFall = p.maxOrder
	rl := p.maxOrder
	if rl >= 12 {
		rl = 12
	}
	p.initRL = -int32(rl) - 1
	p.runLength = p.initRL
	p.prevSuccess = 0

	p.hiUnit -= ppmd8UnitSize
	p.minCtx = p.hiUnit
	p.maxCtx = p.hiUnit
	p.setCtxSuffix(p.minCtx, 0)
	p.setCtxNumStats(p.minCtx, 255)
	p.setCtxFlags(p.minCtx, 0)
	p.setCtxSummFreq(p.minCtx, 256+1)
	p.foundState = p.loUnit
	p.loUnit += u2b(256 / 2)
	p.setCtxStats(p.minCtx, p.foundState)
	for i := uint32(0); i < 256; i++ {
		s := p.foundState + i*6
		p.setStSym(s, byte(i))
		p.setStFreq(s, 1)
		p.setStSucc(s, 0)
	}

	for m := 0; m < 25; m++ {
		for k := 0; k < 8; k++ {
			val := uint16(ppmdBinScale - uint32(ppmdInitBinEsc[k])/uint32(ppmdSQXBinDiv[m]))
			for r := 0; r < 64; r += 8 {
				p.binSumm[m][k+r] = val
			}
		}
	}

	for m := 0; m < 24; m++ {
		for k := 0; k < 32; k++ {
			s := &p.see[m][k]
			s.shift = ppmdPeriodBits - 4
			s.summ = uint16((2*uint32(ppmdSQXSeeBase[m]) + 5) << s.shift)
			s.count = 7
		}
	}
}

func (p *ppmd8) initSQX(maxOrder uint32) {
	p.maxOrder = maxOrder
	p.restartModel()
	p.dummySee = ppmdSee{shift: ppmdPeriodBits, summ: 0, count: 64}
}

func (p *ppmd8) refresh(ctx, oldNU, scale uint32) {
	i := uint32(p.ctxNumStats(ctx))
	s := p.shrinkUnits(p.ctxStats(ctx), oldNU, (i+2)>>1)
	p.setCtxStats(ctx, s)
	flags := (uint32(p.ctxFlags(ctx)) & (0x10 + 0x04*scale))
	if p.stSym(s) >= 0x40 {
		flags += 0x08
	}
	escFreq := uint32(p.ctxSummFreq(ctx)) - uint32(p.stFreq(s))
	nf := uint8((uint32(p.stFreq(s)) + scale) >> scale)
	p.setStFreq(s, nf)
	sumFreq := uint32(nf)
	for i > 0 {
		s += 6
		escFreq -= uint32(p.stFreq(s))
		nf = uint8((uint32(p.stFreq(s)) + scale) >> scale)
		p.setStFreq(s, nf)
		sumFreq += uint32(nf)
		if p.stSym(s) >= 0x40 {
			flags |= 0x08
		}
		i--
	}
	p.setCtxSummFreq(ctx, uint16(sumFreq+((escFreq+scale)>>scale)))
	p.setCtxFlags(ctx, uint8(flags))
}

func (p *ppmd8) restoreModel(c1 uint32) {
	p.text = p.alignOff
	c := p.maxCtx
	for c != c1 {
		ns := p.ctxNumStats(c) - 1
		p.setCtxNumStats(c, ns)
		if ns == 0 {
			s := p.ctxStats(c)
			fl := p.ctxFlags(c) & 0x10
			if p.stSym(s) >= 0x40 {
				fl += 0x08
			}
			p.setCtxFlags(c, fl)
			os := oneState(c)
			p.copyState(os, s)
			p.specialFreeUnit(s)
			p.setStFreq(os, uint8((uint32(p.stFreq(os))+11)>>3))
		} else {
			p.refresh(c, (uint32(ns)+3)>>1, 0)
		}
		c = p.ctxSuffix(c)
	}
	for c != p.minCtx {
		if p.ctxNumStats(c) == 0 {
			os := oneState(c)
			f := p.stFreq(os)
			p.setStFreq(os, f-(f>>1))
		} else {
			sf := p.ctxSummFreq(c) + 4
			p.setCtxSummFreq(c, sf)
			if uint32(sf) > 128+4*uint32(p.ctxNumStats(c)) {
				p.refresh(c, (uint32(p.ctxNumStats(c))+2)>>1, 1)
			}
		}
		c = p.ctxSuffix(c)
	}
	// SQX always uses RESTORE_METHOD_RESTART (0).
	p.restartModel()
}

func (p *ppmd8) createSuccessors(skip bool, s1, c uint32) uint32 {
	upBranch := p.stSucc(p.foundState)
	var ps [ppmd8MaxOrder + 1]uint32
	numPs := 0
	if !skip {
		ps[numPs] = p.foundState
		numPs++
	}
	foundSym := p.stSym(p.foundState)

	for p.ctxSuffix(c) != 0 {
		c = p.ctxSuffix(c)
		var s uint32
		if s1 != 0 {
			s = s1
			s1 = 0
		} else if p.ctxNumStats(c) != 0 {
			s = p.ctxStats(c)
			for p.stSym(s) != foundSym {
				s += 6
			}
			if p.stFreq(s) < ppmd8MaxFreq-9 {
				p.setStFreq(s, p.stFreq(s)+1)
				p.setCtxSummFreq(c, p.ctxSummFreq(c)+1)
			}
		} else {
			s = oneState(c)
			if p.ctxNumStats(p.ctxSuffix(c)) == 0 && p.stFreq(s) < 24 {
				p.setStFreq(s, p.stFreq(s)+1)
			}
		}
		succ := p.stSucc(s)
		if succ != upBranch {
			c = succ
			if numPs == 0 {
				return c
			}
			break
		}
		ps[numPs] = s
		numPs++
	}

	var upState ppmdStateVal
	upState.sym = p.base[upBranch]
	upState.succ = upBranch + 1
	var flags uint8
	if foundSym >= 0x40 {
		flags += 0x10
	}
	if upState.sym >= 0x40 {
		flags += 0x08
	}

	if p.ctxNumStats(c) == 0 {
		upState.freq = p.stFreq(oneState(c))
	} else {
		s := p.ctxStats(c)
		for p.stSym(s) != upState.sym {
			s += 6
		}
		cf := uint32(p.stFreq(s)) - 1
		s0 := uint32(p.ctxSummFreq(c)) - uint32(p.ctxNumStats(c)) - cf
		if 2*cf <= s0 {
			if 5*cf > s0 {
				upState.freq = 2
			} else {
				upState.freq = 1
			}
		} else {
			upState.freq = uint8(1 + (cf+2*s0-3)/s0)
		}
	}

	for numPs > 0 {
		var c1 uint32
		if p.hiUnit != p.loUnit {
			p.hiUnit -= ppmd8UnitSize
			c1 = p.hiUnit
		} else if p.freeList[0] != 0 {
			c1 = p.removeNode(0)
		} else {
			c1 = p.allocUnitsRare(0)
			if c1 == 0 {
				return 0
			}
		}
		p.setCtxNumStats(c1, 0)
		p.setCtxFlags(c1, flags)
		p.writeState(oneState(c1), upState)
		p.setCtxSuffix(c1, c)
		numPs--
		p.setStSucc(ps[numPs], c1)
		c = c1
	}
	return c
}

func (p *ppmd8) reduceOrder(s1, c uint32) uint32 {
	c1 := c
	upBranch := p.text
	foundSym := p.stSym(p.foundState)
	p.setStSucc(p.foundState, upBranch)
	p.orderFall++

	var s uint32
	for {
		if s1 != 0 {
			c = p.ctxSuffix(c)
			s = s1
			s1 = 0
		} else {
			if p.ctxSuffix(c) == 0 {
				return c
			}
			c = p.ctxSuffix(c)
			if p.ctxNumStats(c) != 0 {
				s = p.ctxStats(c)
				for p.stSym(s) != foundSym {
					s += 6
				}
				if p.stFreq(s) < ppmd8MaxFreq-9 {
					p.setStFreq(s, p.stFreq(s)+2)
					p.setCtxSummFreq(c, p.ctxSummFreq(c)+2)
				}
			} else {
				s = oneState(c)
				if p.stFreq(s) < 32 {
					p.setStFreq(s, p.stFreq(s)+1)
				}
			}
		}
		if p.stSucc(s) != 0 {
			break
		}
		p.setStSucc(s, upBranch)
		p.orderFall++
	}

	if p.stSucc(s) <= upBranch {
		s2 := p.foundState
		p.foundState = s
		succ := p.createSuccessors(false, 0, c)
		p.setStSucc(s, succ)
		p.foundState = s2
	}

	if p.orderFall == 1 && c1 == p.maxCtx {
		p.setStSucc(p.foundState, p.stSucc(s))
		p.text--
	}
	return p.stSucc(s)
}

func (p *ppmd8) updateModel() {
	fSucc := p.stSucc(p.foundState)
	fFreq := uint32(p.stFreq(p.foundState))
	fSym := p.stSym(p.foundState)
	var s uint32

	if fFreq < ppmd8MaxFreq/4 && p.ctxSuffix(p.minCtx) != 0 {
		c := p.ctxSuffix(p.minCtx)
		if p.ctxNumStats(c) == 0 {
			s = oneState(c)
			if p.stFreq(s) < 32 {
				p.setStFreq(s, p.stFreq(s)+1)
			}
		} else {
			s = p.ctxStats(c)
			if p.stSym(s) != fSym {
				for {
					s += 6
					if p.stSym(s) == fSym {
						break
					}
				}
				if p.stFreq(s) >= p.stFreq(s-6) {
					p.swapStates(s, s-6)
					s -= 6
				}
			}
			if p.stFreq(s) < ppmd8MaxFreq-9 {
				p.setStFreq(s, p.stFreq(s)+2)
				p.setCtxSummFreq(c, p.ctxSummFreq(c)+2)
			}
		}
	}

	c := p.maxCtx
	if p.orderFall == 0 && fSucc != 0 {
		cs := p.createSuccessors(true, s, p.minCtx)
		if cs == 0 {
			p.setStSucc(p.foundState, 0)
			p.restoreModel(c)
		} else {
			p.setStSucc(p.foundState, cs)
			p.maxCtx = cs
		}
		return
	}

	p.base[p.text] = fSym
	p.text++
	successor := p.text
	if p.text >= p.unitsStart {
		p.restoreModel(c)
		return
	}

	if fSucc == 0 {
		cs := p.reduceOrder(s, p.minCtx)
		if cs == 0 {
			p.restoreModel(c)
			return
		}
		fSucc = cs
	} else if fSucc < p.unitsStart {
		cs := p.createSuccessors(false, s, p.minCtx)
		if cs == 0 {
			p.restoreModel(c)
			return
		}
		fSucc = cs
	}

	p.orderFall--
	if p.orderFall == 0 {
		successor = fSucc
		if p.maxCtx != p.minCtx {
			p.text--
		}
	}

	ns := uint32(p.ctxNumStats(p.minCtx))
	s0 := uint32(p.ctxSummFreq(p.minCtx)) - ns - fFreq
	var flag uint8
	if fSym >= 0x40 {
		flag = 0x08
	}

	for ; c != p.minCtx; c = p.ctxSuffix(c) {
		ns1 := uint32(p.ctxNumStats(c))
		if ns1 != 0 {
			if (ns1 & 1) != 0 {
				oldNU := (ns1 + 1) >> 1
				idx := p.u2i(oldNU)
				if idx != p.u2i(oldNU+1) {
					ptr := p.allocUnits(idx + 1)
					if ptr == 0 {
						p.restoreModel(c)
						return
					}
					oldPtr := p.ctxStats(c)
					copy(p.base[ptr:ptr+u2b(oldNU)], p.base[oldPtr:oldPtr+u2b(oldNU)])
					p.insertNode(oldPtr, idx)
					p.setCtxStats(c, ptr)
				}
			}
			if 3*ns1+1 < ns {
				p.setCtxSummFreq(c, p.ctxSummFreq(c)+1)
			}
		} else {
			s2 := p.allocUnits(0)
			if s2 == 0 {
				p.restoreModel(c)
				return
			}
			p.copyState(s2, oneState(c))
			p.setCtxStats(c, s2)
			nf := p.stFreq(s2)
			if nf < ppmd8MaxFreq/4-1 {
				nf <<= 1
			} else {
				nf = ppmd8MaxFreq - 4
			}
			p.setStFreq(s2, nf)
			extra := uint32(0)
			if ns > 2 {
				extra = 1
			}
			p.setCtxSummFreq(c, uint16(uint32(nf)+p.initEsc+extra))
		}
		summFreq := uint32(p.ctxSummFreq(c))
		cf := 2 * fFreq * (summFreq + 6)
		sf := s0 + summFreq
		if cf < 6*sf {
			val := uint32(1)
			if cf > sf {
				val++
			}
			if cf >= 4*sf {
				val++
			}
			cf = val
			p.setCtxSummFreq(c, uint16(summFreq+4))
		} else {
			val := uint32(4)
			if cf > 9*sf {
				val++
			}
			if cf > 12*sf {
				val++
			}
			if cf > 15*sf {
				val++
			}
			cf = val
			p.setCtxSummFreq(c, uint16(summFreq+cf))
		}
		s2 := p.ctxStats(c) + (ns1+1)*6
		p.setStSucc(s2, successor)
		p.setStSym(s2, fSym)
		p.setStFreq(s2, uint8(cf))
		p.setCtxFlags(c, p.ctxFlags(c)|flag)
		p.setCtxNumStats(c, uint8(ns1+1))
	}
	p.maxCtx = fSucc
	p.minCtx = fSucc
}

func (p *ppmd8) rescale() {
	stats := p.ctxStats(p.minCtx)
	s := p.foundState
	tmp := p.readState(s)
	for s != stats {
		p.copyState(s, s-6)
		s -= 6
	}
	p.writeState(s, tmp)

	escFreq := uint32(p.ctxSummFreq(p.minCtx)) - uint32(p.stFreq(s))
	adder := uint32(0)
	if p.orderFall != 0 {
		adder = 1
	}
	nf := uint8((uint32(p.stFreq(s)) + 4 + adder) >> 1)
	p.setStFreq(s, nf)
	sumFreq := uint32(nf)

	i := uint32(p.ctxNumStats(p.minCtx))
	for i > 0 {
		s += 6
		escFreq -= uint32(p.stFreq(s))
		nf = uint8((uint32(p.stFreq(s)) + adder) >> 1)
		p.setStFreq(s, nf)
		sumFreq += uint32(nf)
		if nf > p.stFreq(s-6) {
			s1 := s
			t := p.readState(s1)
			for {
				p.copyState(s1, s1-6)
				s1 -= 6
				if s1 == stats || t.freq <= p.stFreq(s1-6) {
					break
				}
			}
			p.writeState(s1, t)
		}
		i--
	}

	if p.stFreq(s) == 0 {
		numStats := uint32(p.ctxNumStats(p.minCtx))
		zeroCnt := uint32(0)
		for {
			zeroCnt++
			s -= 6
			if p.stFreq(s) != 0 {
				break
			}
		}
		escFreq += zeroCnt
		newNS := uint8(numStats - zeroCnt)
		p.setCtxNumStats(p.minCtx, newNS)
		if newNS == 0 {
			t := p.readState(stats)
			f := (2*uint32(t.freq) + escFreq - 1) / escFreq
			if f > ppmd8MaxFreq/3 {
				f = ppmd8MaxFreq / 3
			}
			t.freq = uint8(f)
			p.insertNode(stats, p.u2i((numStats+2)>>1))
			fl := p.ctxFlags(p.minCtx) & 0x10
			if t.sym >= 0x40 {
				fl += 0x08
			}
			p.setCtxFlags(p.minCtx, fl)
			p.foundState = oneState(p.minCtx)
			p.writeState(p.foundState, t)
			return
		}
		n0 := (numStats + 2) >> 1
		n1 := (uint32(newNS) + 2) >> 1
		if n0 != n1 {
			p.setCtxStats(p.minCtx, p.shrinkUnits(stats, n0, n1))
		}
		fl := p.ctxFlags(p.minCtx) &^ 0x08
		s = p.ctxStats(p.minCtx)
		if p.stSym(s) >= 0x40 {
			fl |= 0x08
		}
		for k := uint32(newNS); k > 0; k-- {
			s += 6
			if p.stSym(s) >= 0x40 {
				fl |= 0x08
			}
		}
		p.setCtxFlags(p.minCtx, fl)
	}
	p.setCtxSummFreq(p.minCtx, uint16(sumFreq+escFreq-(escFreq>>1)))
	p.setCtxFlags(p.minCtx, p.ctxFlags(p.minCtx)|0x04)
	p.foundState = p.ctxStats(p.minCtx)
}

func (p *ppmd8) makeEscFreq(numMasked1 uint32) (*ppmdSee, uint32) {
	ns := uint32(p.ctxNumStats(p.minCtx))
	if ns != 0xFF {
		row := int(p.ns2Indx[ns+2]) - 3
		col := int(p.ctxFlags(p.minCtx))
		if uint32(p.ctxSummFreq(p.minCtx)) > 11*(ns+1) {
			col++
		}
		if 2*ns < uint32(p.ctxNumStats(p.ctxSuffix(p.minCtx)))+numMasked1 {
			col += 2
		}
		see := &p.see[row][col]
		r := uint32(see.summ >> see.shift)
		see.summ -= uint16(r)
		if r == 0 {
			return see, 1
		}
		return see, r
	}
	return &p.dummySee, 1
}

func (p *ppmd8) nextContext() {
	c := p.stSucc(p.foundState)
	if p.orderFall == 0 && c >= p.unitsStart {
		p.minCtx = c
		p.maxCtx = c
	} else {
		p.updateModel()
		p.minCtx = p.maxCtx
	}
}

func (p *ppmd8) update1() {
	s := p.foundState
	p.setStFreq(s, p.stFreq(s)+4)
	p.setCtxSummFreq(p.minCtx, p.ctxSummFreq(p.minCtx)+4)
	if p.stFreq(s) > p.stFreq(s-6) {
		p.swapStates(s, s-6)
		s -= 6
		p.foundState = s
		if p.stFreq(s) > ppmd8MaxFreq {
			p.rescale()
		}
	}
	p.nextContext()
}

func (p *ppmd8) update1_0() {
	if 2*uint32(p.stFreq(p.foundState)) >= uint32(p.ctxSummFreq(p.minCtx)) {
		p.prevSuccess = 1
	} else {
		p.prevSuccess = 0
	}
	p.runLength += int32(p.prevSuccess)
	p.setCtxSummFreq(p.minCtx, p.ctxSummFreq(p.minCtx)+4)
	nf := p.stFreq(p.foundState) + 4
	p.setStFreq(p.foundState, nf)
	if nf > ppmd8MaxFreq {
		p.rescale()
	}
	p.nextContext()
}

func (p *ppmd8) updateBin() {
	f := p.stFreq(p.foundState)
	if f < 196 {
		p.setStFreq(p.foundState, f+1)
	}
	p.prevSuccess = 1
	p.runLength++
	p.nextContext()
}

func (p *ppmd8) update2() {
	p.setCtxSummFreq(p.minCtx, p.ctxSummFreq(p.minCtx)+4)
	nf := p.stFreq(p.foundState) + 4
	p.setStFreq(p.foundState, nf)
	if nf > ppmd8MaxFreq {
		p.rescale()
	}
	p.runLength = p.initRL
	p.updateModel()
	p.minCtx = p.maxCtx
}

type sqxPPMReader struct {
	src []byte
	pos int
	err bool
}

func (r *sqxPPMReader) readByte() byte {
	pos := r.pos
	r.pos++
	idx := (pos &^ 3) + (3 - (pos & 3))
	if pos >= len(r.src) && pos-len(r.src) >= 8 {
		r.err = true
	}
	if idx < len(r.src) {
		return r.src[idx]
	}
	return 0
}

func (p *ppmd8) getThreshold(total uint32) uint32 {
	p.rng /= total
	return p.code / p.rng
}

func (p *ppmd8) rangeDecode(rd *sqxPPMReader, start, size uint32) {
	start *= p.rng
	p.low += start
	p.code -= start
	p.rng *= size
	for (p.low^(p.low+p.rng)) < ppmdTop || (p.rng < ppmdSQXBot && func() bool {
		p.rng = (uint32(0) - p.low) & (ppmdSQXBot - 1)
		return true
	}()) {
		p.code = (p.code << 8) | uint32(rd.readByte())
		p.rng <<= 8
		p.low <<= 8
	}
}

func (p *ppmd8) getBinSummPtr() *uint16 {
	row := p.ns2Indx[int(p.stFreq(oneState(p.minCtx)))-1]
	col := uint32(p.ns2bsIndx[p.ctxNumStats(p.ctxSuffix(p.minCtx))]) + p.prevSuccess + uint32(p.ctxFlags(p.minCtx)) + uint32((uint32(p.runLength)>>26)&0x20)
	return &p.binSumm[row][col]
}

func ppmdGetMean(summ uint16) uint16 {
	return uint16((uint32(summ) + (1 << (ppmdPeriodBits - 2))) >> ppmdPeriodBits)
}

func (p *ppmd8) decodeSymbol(rd *sqxPPMReader) int {
	var charMask [256]uint8
	if p.ctxNumStats(p.minCtx) != 0 {
		s := p.ctxStats(p.minCtx)
		sf := uint32(p.ctxSummFreq(p.minCtx))
		count := p.getThreshold(sf)
		hiCnt := uint32(p.stFreq(s))
		if count < hiCnt {
			p.rangeDecode(rd, 0, hiCnt)
			p.foundState = s
			sym := p.stSym(s)
			p.update1_0()
			return int(sym)
		}
		p.prevSuccess = 0
		i := uint32(p.ctxNumStats(p.minCtx))
		for i > 0 {
			s += 6
			f := uint32(p.stFreq(s))
			hiCnt += f
			if hiCnt > count {
				p.rangeDecode(rd, hiCnt-f, f)
				p.foundState = s
				sym := p.stSym(s)
				p.update1()
				return int(sym)
			}
			i--
		}
		if count >= sf {
			return -2
		}
		p.rangeDecode(rd, hiCnt, sf-hiCnt)
		for j := range charMask {
			charMask[j] = 1
		}
		charMask[p.stSym(s)] = 0
		for i = uint32(p.ctxNumStats(p.minCtx)); i > 0; i-- {
			s -= 6
			charMask[p.stSym(s)] = 0
		}
	} else {
		prob := p.getBinSummPtr()
		p.rng >>= 14
		if p.code/p.rng < uint32(*prob) {
			p.rangeDecode(rd, 0, uint32(*prob))
			*prob = *prob + (1 << ppmdIntBits) - ppmdGetMean(*prob)
			p.foundState = oneState(p.minCtx)
			sym := p.stSym(p.foundState)
			p.updateBin()
			return int(sym)
		}
		p.rangeDecode(rd, uint32(*prob), (1<<14)-uint32(*prob))
		*prob = *prob - ppmdGetMean(*prob)
		p.initEsc = uint32(ppmd8ExpEscape[*prob>>10])
		for j := range charMask {
			charMask[j] = 1
		}
		charMask[p.stSym(oneState(p.minCtx))] = 0
		p.prevSuccess = 0
	}

	var ps [256]uint32
	for {
		numMasked := uint32(p.ctxNumStats(p.minCtx))
		for {
			p.orderFall++
			suf := p.ctxSuffix(p.minCtx)
			if suf == 0 {
				return -1
			}
			p.minCtx = suf
			if uint32(p.ctxNumStats(p.minCtx)) != numMasked {
				break
			}
		}

		hiCnt := uint32(0)
		s := p.ctxStats(p.minCtx)
		i := uint32(0)
		num := uint32(p.ctxNumStats(p.minCtx)) - numMasked
		for i != num {
			if charMask[p.stSym(s)] != 0 {
				hiCnt += uint32(p.stFreq(s))
				ps[i] = s
				i++
			}
			s += 6
		}

		see, escFreq := p.makeEscFreq(numMasked)
		freqSum := escFreq + hiCnt
		count := p.getThreshold(freqSum)

		if count < hiCnt {
			hiCnt = 0
			idx := 0
			for {
				f := uint32(p.stFreq(ps[idx]))
				hiCnt += f
				if hiCnt > count {
					s = ps[idx]
					p.rangeDecode(rd, hiCnt-f, f)
					see.update()
					p.foundState = s
					sym := p.stSym(s)
					p.update2()
					return int(sym)
				}
				idx++
			}
		}
		if count >= freqSum {
			return -2
		}
		p.rangeDecode(rd, hiCnt, freqSum-hiCnt)
		see.summ += uint16(freqSum)
		for i != 0 {
			i--
			charMask[p.stSym(ps[i])] = 0
		}
	}
}

func (p *ppmd8) decodeSQX(ready *bool, src, dst []byte) error {
	if len(src) < 4 {
		return errors.New("sqx ppmd: stream too short")
	}
	rd := sqxPPMReader{src: src}
	p.low = 0
	p.rng = 0xFFFFFFFF
	p.code = 0
	for i := 0; i < 4; i++ {
		p.code = (p.code << 8) | uint32(rd.readByte())
	}

	var params [3]uint32
	widths := [3]int{1, 8, 10}
	for i := 0; i < 3; i++ {
		if i > 0 && params[0] != 0 {
			break
		}
		for j := 0; j < widths[i]; j++ {
			bit := p.getThreshold(2)
			if bit > 1 {
				return errors.New("sqx ppmd: corrupt header bit")
			}
			params[i] = (params[i] << 1) | bit
			p.rangeDecode(&rd, bit, 1)
			if rd.err {
				return errors.New("sqx ppmd: truncated header")
			}
		}
	}

	if params[0] != 0 {
		if !*ready {
			return errors.New("sqx ppmd: continued stream without active model")
		}
	} else {
		if params[1] < ppmd8MinOrder || params[1] > ppmd8MaxOrder || params[2] < 1 || params[2] > 64 {
			return errors.New("sqx ppmd: invalid order or memory parameter")
		}
		p.alloc(params[2] << 20)
		p.initSQX(params[1])
		*ready = true
	}

	for i := range dst {
		sym := p.decodeSymbol(&rd)
		if rd.err || sym < 0 {
			return errors.New("sqx ppmd: decode failed")
		}
		dst[i] = byte(sym)
	}
	return nil
}
