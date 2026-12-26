package hap

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
)

// hapDecoder implements Harald Feldmann's Hamarsoft HAP 3.00 order-4 PPM
// arithmetic decompressor (reverse-engineered from PAH3.EXE @ 0x01CC..0x0AEF).
type hapDecoder struct {
	src     []byte
	pos     int
	overrun int
	bitBuf  byte
	bitLeft int

	low  uint16
	high uint16
	code uint16

	// 32 KiB context/pool tables matching PAH3 segment allocations (0x0410..0x047D)
	ctxCount  []uint16 // [32768] symbols in context minus 1
	ctxBase   []uint16 // [32768] starting slot in sym/freq/child pools
	symPool   []byte   // [32768] symbol bytes
	freqPool  []byte   // [32768] symbol frequencies
	childPool []uint16 // [32768] child context IDs (and free-list next pointers)
	freeHead  []uint16 // [257] slab free lists indexed by size (1..256)

	// Exclusion table & rollback stack
	excl      [256]byte
	exclStack [256]byte
	exclTop   int

	// Active order-0..4 context chain
	nextCtx  uint16    // next unallocated context ID (<= 32767)
	curCtx   [5]uint16 // [0x5C0..0x5C8]
	prevCtx  [5]uint16 // [0x5CE..0x5D6]
	prevIdx  [5]uint16 // [0x578..0x580]
	foundIdx [5]uint16 // [0x60C..0x614]
	status   [5]int16  // [0x5EE..0x5F6]
	ctxLen   [5]uint16 // [0x582..0x58A]
	ctxStart [5]uint16 // [0x5B0..0x5B8]
	curSym   byte
}

func decodeLearned(cdata []byte, origSize uint32) ([]byte, error) {
	if origSize == 0 {
		return nil, nil
	}
	initCap, err := archiveutil.CheckOutputSize(int64(origSize), 0)
	if err != nil {
		return nil, err
	}
	if len(cdata) < 2 {
		return nil, fmt.Errorf("hap: compressed payload too short (%d bytes)", len(cdata))
	}

	d := &hapDecoder{
		src:       cdata,
		ctxCount:  make([]uint16, 32768),
		ctxBase:   make([]uint16, 32768),
		symPool:   make([]byte, 32768),
		freqPool:  make([]byte, 32768),
		childPool: make([]uint16, 32768),
		freeHead:  make([]uint16, 257),
	}

	d.initModel()
	d.initArith()

	out := make([]byte, 0, initCap)
	for uint32(len(out)) < origSize {
		if d.overrun > 8 {
			return nil, fmt.Errorf("hap: %w", io.ErrUnexpectedEOF)
		}
		// Reset exclusion mask from previous symbol.
		for i := 0; i < d.exclTop; i++ {
			d.excl[d.exclStack[i]] = 0xFF
		}
		d.exclTop = 0
		for i := 0; i < 5; i++ {
			d.foundIdx[i] = 0xFFFF
		}

		ord := 4
		for {
			for ord > 0 && d.curCtx[ord] == 0xFFFF {
				d.status[ord] = -2
				ord--
			}

			res, lo, hi, tot := d.decodeCtx(ord)
			if res == 0 {
				d.arithUpdate(lo, hi, tot)
				d.status[ord] = -5
				break
			}
			if res == -4 {
				d.arithUpdate(lo, hi, tot)
			}
			d.status[ord] = -7
			ord--
			if ord < 0 {
				return nil, fmt.Errorf("hap: PPM underflow at byte %d", len(out))
			}
		}

		out = append(out, d.curSym)

		// Update / promote contexts from decoded order up to order 4.
		reset := false
		for ord <= 4 {
			if d.status[ord] == -7 {
				d.updateExist(ord)
			}
			switch d.status[ord] {
			case -3:
				idx := d.growCtx(d.curCtx[ord])
				d.foundIdx[ord] = idx
				if idx == 0xFFFF {
					d.initModel()
					reset = true
				}
			case -2:
				newID := d.allocCtx()
				if newID == 0xFFFF {
					d.initModel()
					reset = true
				} else {
					d.curCtx[ord] = newID
					d.foundIdx[ord] = 0
					pSlot := d.ctxBase[d.prevCtx[ord]] + d.prevIdx[ord]
					d.childPool[pSlot] = newID
				}
			}
			if reset {
				break
			}
			ord++
		}

		if reset {
			continue
		}

		// Populate foundIdx[1..3] and shift context chain for next byte.
		d.foundIdx[1] = uint16(d.curSym)
		for k := 2; k <= 3; k++ {
			if d.foundIdx[k] == 0xFFFF {
				c := d.curCtx[k]
				base := d.ctxBase[c]
				cnt := int(d.ctxCount[c]) + 1
				for i := 0; i < cnt; i++ {
					if d.symPool[base+uint16(i)] == d.curSym {
						d.foundIdx[k] = uint16(i)
						break
					}
				}
			}
		}
		for k := 3; k >= 1; k-- {
			c := d.curCtx[k]
			d.prevCtx[k+1] = c
			d.prevIdx[k+1] = d.foundIdx[k]
			d.curCtx[k+1] = d.childPool[d.ctxBase[c]+d.foundIdx[k]]
		}
	}

	return out, nil
}

// initModel matches PAH3 @ 0x04B0..0x0640.
func (d *hapDecoder) initModel() {
	for i := range d.freeHead {
		d.freeHead[i] = 0xFFFF
	}
	d.freeHead[256] = 0x0300
	d.freeHead[1] = 0x0203

	d.ctxCount[0] = 0x00FF
	d.ctxCount[1] = 0x00FF
	d.ctxCount[2] = 0
	d.ctxCount[3] = 0
	d.ctxCount[4] = 0

	d.ctxBase[0] = 0x0000
	d.ctxBase[1] = 0x0100
	d.ctxBase[2] = 0x0200
	d.ctxBase[3] = 0x0201
	d.ctxBase[4] = 0x0202

	for i := 0; i < 256; i++ {
		d.symPool[i] = byte(i)
		d.symPool[0x100+i] = byte(i)
		d.freqPool[i] = 1
		d.freqPool[0x100+i] = 0
		d.childPool[i] = 1
		d.childPool[0x100+i] = 0xFFFF
	}
	// Pre-seeded contexts for "the" and "he" (PAH3 @ 0x053A..0x0596)
	d.symPool[0x200] = 'h'
	d.symPool[0x201] = 'e'
	d.symPool[0x202] = 'e'
	d.freqPool[0x200] = 0
	d.freqPool[0x201] = 0
	d.freqPool[0x202] = 0
	d.childPool[0x174] = 2 // 't' -> ctx 2
	d.childPool[0x200] = 3 // "th" -> ctx 3
	d.childPool[0x201] = 0xFFFF
	d.childPool[0x168] = 4 // 'h' -> ctx 4
	d.childPool[0x202] = 0xFFFF

	// Chain 256-slot slabs: 0x0300, 0x0400, ..., 0x7F00
	addr := uint16(0x0300)
	for i := 0; i < 0x7C; i++ {
		d.childPool[addr] = addr + 0x0100
		addr += 0x0100
	}
	d.childPool[addr] = 0xFFFF

	// Chain 1-slot slabs: 0x0203 .. 0x02FF
	for s := uint16(0x0203); s < 0x02FF; s++ {
		d.childPool[s] = s + 1
	}
	d.childPool[0x02FF] = 0xFFFF

	d.nextCtx = 5
	d.curCtx = [5]uint16{0, 1, 0xFFFF, 0xFFFF, 0xFFFF}
	d.prevCtx = [5]uint16{0, 0, 1, 3, 4}
	d.prevIdx = [5]uint16{0, 0x65, 0x65, 0, 0}

	d.exclTop = 0
	for i := range d.excl {
		d.excl[i] = 0xFF
	}
}

// initArith matches PAH3 @ 0x09BA..0x0A1D.
func (d *hapDecoder) initArith() {
	d.low = 0
	d.high = 0xFFFF
	d.code = binary.BigEndian.Uint16(d.src[0:2])
	d.pos = 2
	d.bitLeft = 0
}

func (d *hapDecoder) nextBit() uint16 {
	if d.bitLeft == 0 {
		if d.pos < len(d.src) {
			d.bitBuf = d.src[d.pos]
			d.pos++
		} else {
			d.bitBuf = 0
			d.overrun++
		}
		d.bitLeft = 8
	}
	d.bitLeft--
	bit := uint16((d.bitBuf >> 7) & 1)
	d.bitBuf <<= 1
	return bit
}

// arithUpdate matches PAH3 @ 0x0A1E..0x0AEF.
func (d *hapDecoder) arithUpdate(loBound, hiBound, total uint16) {
	span := uint64(d.high-d.low) + 1
	oldLow := uint64(d.low)
	if hiBound != total {
		d.high = uint16(oldLow + (span*uint64(hiBound))/uint64(total) - 1)
	}
	if loBound != 0 {
		d.low = uint16(oldLow + (span*uint64(loBound))/uint64(total))
	}

	for {
		if ((d.high ^ d.low) & 0x8000) == 0 {
			// Top bits match: shift out.
		} else if (d.low&0x4000) != 0 && (d.high&0x4000) == 0 {
			// Underflow: toggle bit 14.
			d.code ^= 0x4000
			d.high |= 0x4000
			d.low &= 0x3FFF
		} else {
			break
		}
		d.low <<= 1
		d.high = (d.high << 1) | 1
		d.code = (d.code << 1) | d.nextBit()
	}
}

// decodeCtx matches PAH3 @ 0x07FE..0x0977.
// Returns res: 0 (decoded symbol), -4 (escaped via arith coder), -9 (0 active symbols).
func (d *hapDecoder) decodeCtx(ord int) (res int, loBound, hiBound, total uint16) {
	c := d.curCtx[ord]
	cnt := int(d.ctxCount[c]) + 1
	base := d.ctxBase[c]
	d.ctxLen[ord] = uint16(cnt)
	d.ctxStart[ord] = base

	var cdf [258]uint16 // stack layout: cdf[0]=total, cdf[1]=cum, ..., cdf[cnt+1]=0
	for {
		var cum uint16
		var active uint16
		// Build cumulative sums from cnt-1 down to 0.
		for i := cnt - 1; i >= 0; i-- {
			slot := base + uint16(i)
			sym := d.symPool[slot]
			f := d.freqPool[slot] & d.excl[sym]
			cdf[i+2] = cum
			cum += uint16(f)
			if f != 0 {
				active++
			}
		}
		cdf[1] = cum
		if cum == 0 {
			return -9, 0, 0, 0
		}

		tot := cum
		if ord != 0 {
			tot += active
			if (tot&1) != 0 && active >= 2 {
				tot--
			}
			if tot >= 0x3FFF {
				for i := 0; i < cnt; i++ {
					d.freqPool[base+uint16(i)] >>= 1
				}
				continue
			}
		}
		cdf[0] = tot

		// Compute scaled arithmetic target value in [0, tot-1].
		r := uint64(d.high-d.low) + 1
		v := uint16(((uint64(d.code-d.low)+1)*uint64(tot) - 1) / r)

		// Find first k >= 1 with v >= cdf[k].
		k := 1
		for k <= cnt+1 && v < cdf[k] {
			k++
		}
		hiB := cdf[k-1]
		loB := cdf[k]

		if k == 1 {
			// Escape: exclude all symbols in this context with freq > 0.
			for i := 0; i < cnt; i++ {
				slot := base + uint16(i)
				if d.freqPool[slot] > 0 {
					s := d.symPool[slot]
					if d.excl[s] != 0 {
						d.excl[s] = 0
						d.exclStack[d.exclTop] = s
						d.exclTop++
					}
				}
			}
			return -4, loB, hiB, tot
		}

		idx := k - 2
		d.foundIdx[ord] = uint16(idx)
		slot := base + uint16(idx)
		d.curSym = d.symPool[slot]
		if d.freqPool[slot] == 0xFF {
			for i := 0; i < cnt; i++ {
				d.freqPool[base+uint16(i)] >>= 1
			}
		}
		d.freqPool[slot]++
		return 0, loB, hiB, tot
	}
}

// updateExist matches PAH3 @ 0x0978..0x09B9.
func (d *hapDecoder) updateExist(ord int) {
	base := d.ctxStart[ord]
	cnt := int(d.ctxLen[ord])
	for i := 0; i < cnt; i++ {
		if d.symPool[base+uint16(i)] == d.curSym {
			d.freqPool[base+uint16(i)]++
			d.foundIdx[ord] = uint16(i)
			d.status[ord] = -8
			return
		}
	}
	d.status[ord] = -3
}

// allocCtx matches PAH3 @ 0x0642..0x0708 (allocates a new 1-symbol context).
func (d *hapDecoder) allocCtx() uint16 {
	if d.nextCtx >= 32768 {
		return 0xFFFF
	}
	id := d.nextCtx
	d.nextCtx++

	slot := d.freeHead[1]
	if slot != 0xFFFF {
		d.freeHead[1] = d.childPool[slot]
		d.symPool[slot] = d.curSym
		d.freqPool[slot] = 1
		d.ctxBase[id] = slot
		d.ctxCount[id] = 0
		d.childPool[slot] = 0xFFFF
		return id
	}

	// Split the smallest available slab of size >= 2.
	for sz := 2; sz <= 256; sz++ {
		if d.freeHead[sz] != 0xFFFF {
			slot = d.freeHead[sz]
			d.freeHead[sz] = d.childPool[slot]
			d.symPool[slot] = d.curSym
			d.freqPool[slot] = 1
			d.ctxBase[id] = slot
			d.ctxCount[id] = 0
			d.childPool[slot] = 0xFFFF
			// Push remainder (sz-1 slots starting at slot+1) onto freeHead[sz-1].
			rem := slot + 1
			d.childPool[rem] = d.freeHead[sz-1]
			d.freeHead[sz-1] = rem
			return id
		}
	}
	return 0xFFFF
}

// growCtx matches PAH3 @ 0x070A..0x07FC (grows an existing context by 1 symbol).
func (d *hapDecoder) growCtx(ctxID uint16) uint16 {
	oldCnt := int(d.ctxCount[ctxID]) + 1
	need := oldCnt + 1
	if need > 256 {
		return 0xFFFF
	}

	// Find smallest available slab of size >= need.
	foundSz := -1
	for sz := need; sz <= 256; sz++ {
		if d.freeHead[sz] != 0xFFFF {
			foundSz = sz
			break
		}
	}
	if foundSz < 0 {
		return 0xFFFF
	}

	newBase := d.freeHead[foundSz]
	d.freeHead[foundSz] = d.childPool[newBase]
	if foundSz > need {
		remSz := foundSz - need
		remBase := newBase + uint16(need)
		d.childPool[remBase] = d.freeHead[remSz]
		d.freeHead[remSz] = remBase
	}

	oldBase := d.ctxBase[ctxID]
	d.ctxCount[ctxID]++
	d.ctxBase[ctxID] = newBase

	for i := 0; i < oldCnt; i++ {
		d.symPool[newBase+uint16(i)] = d.symPool[oldBase+uint16(i)]
		d.freqPool[newBase+uint16(i)] = d.freqPool[oldBase+uint16(i)]
		d.childPool[newBase+uint16(i)] = d.childPool[oldBase+uint16(i)]
	}
	d.symPool[newBase+uint16(oldCnt)] = d.curSym
	d.freqPool[newBase+uint16(oldCnt)] = 1
	d.childPool[newBase+uint16(oldCnt)] = 0xFFFF

	// Return old slab to freeHead[oldCnt].
	d.childPool[oldBase] = d.freeHead[oldCnt]
	d.freeHead[oldCnt] = oldBase
	return uint16(oldCnt)
}
