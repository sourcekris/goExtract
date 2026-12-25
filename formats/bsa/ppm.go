package bsa

import "errors"

// Method 9: Order-0..5 PPM trie + 16-bit binary range decoder
// (ported from roytam1/bsabsn bsn_ppm.c).

const (
	ppmNCtx  = 11264
	ppmNPool = 22528
	ppmNHash = 65536
)

type ppmDecoder struct {
	hHead     []int
	hNext     []int
	nFreq     []int
	nChild    []int
	nSym      []byte
	nOrd      []byte
	nCtx      []byte
	mtfP      []int
	mtfN      []int
	xFlag     [258]byte
	xList     [260]byte
	xCount    int
	hist      [8]byte
	oh        [6]int
	oC4       int
	ctxN      [10]int
	ctxF      [9]int
	lvlT      [8]int
	escAcc    int
	lvlIdx    int
	freeHead  int
	clockHand int
	maxOrd    int
	ord5cnt   int
	mtfHead   int
	mtfTail   int

	rcCode uint32
	rcBits int
	rcLo   uint16
	rcHi   uint16
	rcVal  uint16

	inBase  []byte
	inPos   int
	inTrail []byte
	inTPos  int

	out      []byte
	outCap   int
	textMode bool
	outFail  bool
}

func newPPMDecoder(packed, trail []byte, outCap int, textMode bool) *ppmDecoder {
	initCap := outCap
	if initCap > 1<<20 {
		initCap = 1 << 20
	}
	d := &ppmDecoder{
		hHead:    make([]int, ppmNHash),
		hNext:    make([]int, ppmNCtx),
		nFreq:    make([]int, ppmNPool),
		nChild:   make([]int, ppmNPool),
		nSym:     make([]byte, ppmNPool),
		nOrd:     make([]byte, ppmNPool),
		nCtx:     make([]byte, ppmNCtx*5),
		mtfP:     make([]int, ppmNCtx),
		mtfN:     make([]int, ppmNCtx),
		inBase:   packed,
		inTrail:  trail,
		out:      make([]byte, 0, initCap),
		outCap:   outCap,
		textMode: textMode,
	}

	for i := range d.hHead {
		d.hHead[i] = -1
	}
	for i := 0; i < ppmNCtx; i++ {
		d.hNext[i] = -1
		d.nOrd[i] = 0xff
		d.mtfN[i] = i + 1
		d.mtfP[i] = i - 1
		d.nChild[i] = -1
	}
	for i := ppmNCtx; i < ppmNPool-1; i++ {
		d.nChild[i] = i + 1
	}
	d.nChild[ppmNPool-1] = -1

	d.freeHead = ppmNCtx
	d.clockHand = 0
	d.mtfHead = ppmNCtx - 1
	d.mtfTail = 0
	d.maxOrd = 5
	d.ord5cnt = ppmNCtx >> 2
	return d
}

func (d *ppmDecoder) inByte() int {
	if d.inPos < len(d.inBase) {
		b := d.inBase[d.inPos]
		d.inPos++
		return int(b)
	}
	if d.inTPos < len(d.inTrail) {
		b := d.inTrail[d.inTPos]
		d.inTPos++
		return int(b)
	}
	return -1
}

func (d *ppmDecoder) inWord() uint32 {
	b0 := d.inByte()
	if b0 < 0 {
		return 0xffffffff
	}
	b1 := d.inByte()
	if b1 < 0 {
		return 0xffff
	}
	return (uint32(b0) << 8) | uint32(b1)
}

func (d *ppmDecoder) rcRefill(n int) {
	d.rcCode <<= uint(n)
	d.rcBits -= n
	if d.rcBits >= 0 {
		return
	}
	k := -d.rcBits
	var w uint32
	if d.inPos+2 <= len(d.inBase) {
		w = (uint32(d.inBase[d.inPos]) << 8) | uint32(d.inBase[d.inPos+1])
		d.inPos += 2
	} else {
		w = d.inWord()
	}
	d.rcCode |= w << uint(k)
	d.rcBits += 16
}

func (d *ppmDecoder) rcDecode(a1, a2, total uint32) {
	rng := uint32(d.rcHi) - uint32(d.rcLo) + 1
	hi := uint32(uint16(uint32(d.rcLo-1) + (a2*rng)/total))
	lo := uint32(d.rcLo) + uint32(uint16((a1*rng)/total))
	val := uint32(d.rcVal)

	for {
		if ((hi ^ lo) & 0x8000) != 0 {
			if (lo&0x4000) == 0 || (hi&0x4000) != 0 {
				break
			}
			lo &= 0x3fff
			val ^= 0x4000
			hi |= 0x4000
		}
		carry := d.rcCode >> 31
		hi = 2*hi + 1
		lo *= 2
		val = uint32(uint16(2 * val))
		d.rcCode *= 2
		d.rcBits--
		if d.rcBits < 0 {
			k := -d.rcBits
			var w uint32
			if d.inPos+2 <= len(d.inBase) {
				w = (uint32(d.inBase[d.inPos]) << 8) | uint32(d.inBase[d.inPos+1])
				d.inPos += 2
			} else {
				w = d.inWord()
			}
			d.rcCode |= w << uint(k)
			d.rcBits += 16
		}
		val = uint32(uint16(val + carry))
	}
	d.rcHi = uint16(hi)
	d.rcLo = uint16(lo)
	d.rcVal = uint16(val)
}

func (d *ppmDecoder) ctxFind() int {
	for v0 := d.oC4 - 1; v0 >= 0; v0-- {
		for v1 := d.hHead[d.oh[v0]]; v1 != -1; v1 = d.hNext[v1] {
			if int(d.nOrd[v1]) != v0 {
				continue
			}
			if v0 == 0 {
				d.oC4 = 0
				return v1
			}
			match := true
			base := 5 * v1
			for k := 0; k < v0; k++ {
				if d.hist[k] != d.nCtx[base+k] {
					match = false
					break
				}
			}
			if match {
				d.oC4 = v0
				return v1
			}
		}
	}
	return -1
}

func (d *ppmDecoder) ctxSetup() int {
	d.oh[1] = int(d.hist[0])
	d.lvlIdx = 0
	d.oh[2] = int(d.hist[1]) ^ (4 * d.oh[1])
	d.oh[3] = int(d.hist[2]) ^ (4 * d.oh[2])
	d.oh[4] = int(d.hist[3]) ^ (4 * d.oh[3])
	d.oh[5] = int(d.hist[4]) ^ (4 * d.oh[4])
	for v0 := d.xCount - 1; v0 >= 0; v0-- {
		d.xFlag[d.xList[v0]] = 0
	}
	d.xCount = 0
	d.oC4 = 6
	return d.ctxFind()
}

func (d *ppmDecoder) decodeSym(a1 int) int {
	v2, v29, v3, v4 := 0, 0, 0, 0
	v31 := a1
	for v5 := a1; v5 != -1; v5 = d.nChild[v5] {
		v2++
		f := d.nFreq[v5]
		if d.xFlag[d.nSym[v5]] != 0 {
			v29 += f
		} else {
			v3 += f
			if f < 4 {
				v4++
			}
		}
	}

	v27 := a1
	if v3 <= 0x1000 {
		v27 = -1
	}
	tot := uint32(v29 + v3)
	d.lvlT[d.lvlIdx] = int(tot)

	switch {
	case tot == 1:
		v4 = 1
	case v2 > 1:
		if v2 == 256 {
			v4 = 1
		} else if 2*v2 >= int(tot) {
			v4 = int((uint32(2*v2) * uint32(v4)) / tot)
			if int(tot) == v2 {
				v4 += v2 >> 2
			}
			if v4 == 0 {
				v4 = 1
			}
		} else if v4 == 0 {
			v4 = 1
		}
	case v4 == 0:
		v4 = 1
	}

	rescaleFreqs := func() {
		for cur := v27; cur != -1; cur = d.nChild[cur] {
			if d.nFreq[cur] > 1 {
				d.nFreq[cur] >>= 1
			}
		}
	}

	var total30 uint32
	v9 := v31
	var v13, v14 int

	if d.escAcc < 4 {
		total30 = uint32(v4 + v3)
		thr := ((total30 * (uint32(d.rcVal) - uint32(d.rcLo) + 1)) - 1) / (uint32(d.rcHi) - uint32(d.rcLo) + 1)
		t16 := uint32(uint16(thr))
		for v9 != -1 {
			if d.xFlag[d.nSym[v9]] == 0 {
				if uint32(v13+d.nFreq[v9]) > t16 {
					break
				}
				v13 += d.nFreq[v9]
			}
			v9 = d.nChild[v9]
		}
		if v9 != -1 {
			v14 = d.nFreq[v9]
		}
	} else {
		v28 := uint(2)
		if v3 > 6 {
			v28 = 1
		}
		total30 = uint32(v4) + (uint32(v3) << v28)
		thr := ((total30 * (uint32(d.rcVal) - uint32(d.rcLo) + 1)) - 1) / (uint32(d.rcHi) - uint32(d.rcLo) + 1)
		t16 := uint32(uint16(thr))
		v12 := 0
		for v9 != -1 {
			if d.xFlag[d.nSym[v9]] == 0 {
				if (uint32(v12+d.nFreq[v9]) << v28) > t16 {
					break
				}
				v12 += d.nFreq[v9]
			}
			v9 = d.nChild[v9]
		}
		v13 = v12 << v28
		if v9 != -1 {
			v14 = int(uint32(d.nFreq[v9]) << v28)
		}
	}

	if v9 != -1 && v14 != 0 {
		d.rcDecode(uint32(v13), uint32(v13+v14), total30)
		d.ctxN[d.lvlIdx+1] = v9
		d.ctxF[d.lvlIdx] = v31
		d.lvlIdx++
		d.escAcc++
		rescaleFreqs()
		return int(d.nSym[v9])
	}

	// Escape path
	e2 := total30 - uint32(v4)
	d.rcDecode(e2, total30, total30)
	v20 := v31
	for {
		sym := d.nSym[v20]
		if d.xFlag[sym] == 0 {
			d.xList[d.xCount] = sym
			d.xCount++
			d.xFlag[sym] = 1
		}
		if d.nChild[v20] == -1 {
			break
		}
		v20 = d.nChild[v20]
	}
	d.ctxN[d.lvlIdx+1] = v20
	d.ctxF[d.lvlIdx] = ^v31
	d.lvlIdx++
	d.escAcc = 0
	rescaleFreqs()
	return 256
}

func (d *ppmDecoder) modelUpdate(lit byte) {
	v1 := d.lvlIdx
	if v1 == 0 {
		return
	}
	v2 := d.freeHead
	v3 := d.clockHand
	v21 := v2

	for v1 > 0 {
		v4 := d.ctxN[v1]
		v1--
		v20 := v4
		d.lvlIdx = v1
		if d.ctxF[v1] < 0 {
			if v2 == -1 {
				// Free list empty: clock sweep & rescale
				for {
					for {
						v3++
						if v3 == ppmNCtx {
							v3 = 0
						}
						if d.nChild[v3] != -1 {
							break
						}
					}
					inStack := false
					for v5 := 0; v5 <= v1; v5++ {
						v7 := d.ctxF[v5]
						if v7 < 0 {
							v7 = ^v7
						}
						if v7 == v3 {
							inStack = true
							break
						}
					}
					if !inStack {
						break
					}
				}
				d.clockHand = v3
				v8 := d.nFreq[v3]
				for c := d.nChild[v3]; c != -1; c = d.nChild[c] {
					if d.nFreq[c] > v8 {
						v8 = d.nFreq[c]
					}
				}
				v11 := v8 + 1
				v10 := v3
				for v10 != -1 {
					v19 := v10
					if d.nChild[v3] == -1 {
						break
					}
					v12 := v10
					v13 := d.nFreq[v10]
					if v13 >= v11 {
						v10 = d.nChild[v10]
						d.nFreq[v12] = int(uint32(v13) / uint32(v11))
					} else if v10 == v3 {
						v14 := d.nChild[v10]
						d.nFreq[v10] = d.nFreq[v14]
						d.nSym[v10] = d.nSym[v14]
						d.nChild[v10] = d.nChild[v14]
						d.nChild[v14] = v21
						v21 = v14
					} else {
						v15 := v3
						for i := d.nChild[v3]; i != v10; i = d.nChild[i] {
							v15 = i
						}
						v10 = d.nChild[v10]
						d.nChild[v15] = v10
						d.nChild[v12] = v21
						v21 = v19
					}
				}
				v1 = d.lvlIdx
				v4 = v20
				v2 = v21
			}
			d.nChild[v4] = v2
			v17 := v2
			v4 = v2
			d.nFreq[v17] = 0
			v2 = d.nChild[v2]
			d.nChild[v17] = -1
			v21 = v2
			d.freeHead = v2
			d.nSym[v4] = lit
		}
		d.nFreq[v4]++
	}
}

func (d *ppmDecoder) nodeCreate(order int, sym byte) {
	v2 := d.mtfHead
	v4 := d.nOrd[v2]
	d.mtfHead = d.mtfP[v2]

	v5 := d.mtfTail
	d.mtfN[v2] = v5
	d.mtfTail = v2
	d.mtfP[v5] = v2

	if v4 != 0xff {
		if v4 == 5 {
			d.ord5cnt--
			if d.ord5cnt == 0 {
				d.maxOrd = 4
			}
		}
		v6 := 0
		if v4 > 0 {
			base := 5 * v2
			v6 = int(d.nCtx[base])
			if v4 > 1 {
				v6 = int(d.nCtx[base+1]) ^ (4 * v6)
			}
			if v4 > 2 {
				v6 = int(d.nCtx[base+2]) ^ (4 * v6)
			}
			if v4 > 3 {
				v6 = int(d.nCtx[base+3]) ^ (4 * v6)
			}
			if v4 > 4 {
				v6 = int(d.nCtx[base+4]) ^ (4 * v6)
			}
		}
		if d.hHead[v6] == v2 {
			d.hHead[v6] = d.hNext[v2]
		} else {
			v7 := d.hHead[v6]
			for i := d.hNext[v7]; i != v2; i = d.hNext[i] {
				v7 = i
			}
			d.hNext[v7] = d.hNext[v2]
		}
		if v9 := d.nChild[v2]; v9 != -1 {
			v10 := d.freeHead
			for v9 != -1 {
				v11 := d.nChild[v9]
				d.nChild[v9] = v10
				v10 = v9
				v9 = v11
			}
			d.freeHead = v10
		}
	}

	d.nSym[v2] = sym
	d.nChild[v2] = -1
	d.nFreq[v2] = 1
	d.nOrd[v2] = byte(order)
	base := 5 * v2
	d.nCtx[base] = d.hist[0]
	d.nCtx[base+1] = d.hist[1]
	d.nCtx[base+2] = d.hist[2]
	d.nCtx[base+3] = d.hist[3]
	d.nCtx[base+4] = d.hist[4]

	h := 0
	if order > 0 {
		h = int(d.hist[0])
		if order > 1 {
			h = int(d.hist[1]) ^ (4 * h)
		}
		if order > 2 {
			h = int(d.hist[2]) ^ (4 * h)
		}
		if order > 3 {
			h = int(d.hist[3]) ^ (4 * h)
		}
		if order > 4 {
			h = int(d.hist[4]) ^ (4 * h)
		}
	}
	d.hNext[v2] = d.hHead[h]
	d.hHead[h] = v2
}

func (d *ppmDecoder) putOut(c byte) {
	if len(d.out) >= d.outCap {
		d.outFail = true
		return
	}
	d.out = append(d.out, c)
}

func (d *ppmDecoder) flushStage(buf []byte) {
	if d.textMode {
		for _, b := range buf {
			if b == 10 {
				d.putOut(13)
			}
			d.putOut(b)
		}
		return
	}
	for _, b := range buf {
		d.putOut(b)
	}
}

func decodePPM(packed, trail []byte, outSize int, textMode bool) ([]byte, error) {
	if outSize == 0 {
		return nil, nil
	}
	d := newPPMDecoder(packed, trail, outSize, textMode)
	_ = d.inByte() // first stream byte: version flag, ignored

	d.rcRefill(16)
	d.rcLo = 0
	d.rcHi = 0xffff
	d.rcVal = 0
	for i := 0; i < 16; i++ {
		b := uint16(d.rcCode >> 31)
		d.rcVal *= 2
		d.rcRefill(1)
		d.rcVal += b
	}

	var stage [1024]byte
	stageP := 0

	for {
		v6 := d.ctxSetup()
		var v17 int
		v18 := d.maxOrd + 1
		sym := 256

		if v6 != -1 {
			v17 = int(d.nOrd[v6]) + 1
			for {
				sym = d.decodeSym(v6)
				if sym != 256 {
					break
				}
				v6 = d.ctxFind()
				if v6 == -1 {
					break
				}
			}
			if v6 != -1 {
				// Move hit context to MRU tail.
				v10 := d.mtfTail
				if v6 != v10 {
					if v6 == d.mtfHead {
						d.mtfHead = d.mtfP[v6]
					} else {
						v11 := d.mtfN[v6]
						d.mtfP[v11] = d.mtfP[v6]
						d.mtfN[d.mtfP[v6]] = v11
					}
					d.mtfP[v10] = v6
					d.mtfN[v6] = v10
					d.mtfTail = v6
				}
			}
		}

		if v6 == -1 {
			// Order -1 literal or EOF (256)
			total := uint32(0x101 - d.xCount)
			thr := ((total * (uint32(d.rcVal) - uint32(d.rcLo) + 1)) - 1) / (uint32(d.rcHi) - uint32(d.rcLo) + 1)
			t16 := uint32(uint16(thr))
			var v8 uint32
			v7 := 0
			for v7 < 256 {
				if d.xFlag[v7] == 0 {
					if v8 >= t16 {
						break
					}
					v8++
				}
				v7++
			}
			d.rcDecode(v8, v8+1, total)
			sym = v7
		}

		if sym == 256 {
			break
		}
		b := byte(sym)
		d.modelUpdate(b)
		for ord := v18; ord > v17; ord-- {
			d.nodeCreate(ord-1, b)
		}

		stage[stageP] = b
		stageP++
		if stageP >= len(stage) {
			d.flushStage(stage[:stageP])
			if d.outFail {
				return nil, errors.New("bsa/ppm: output exceeded declared size")
			}
			stageP = 0
		}

		d.hist[4] = d.hist[3]
		d.hist[3] = d.hist[2]
		d.hist[2] = d.hist[1]
		d.hist[1] = d.hist[0]
		d.hist[0] = b
	}

	if stageP > 0 {
		d.flushStage(stage[:stageP])
		if d.outFail {
			return nil, errors.New("bsa/ppm: output exceeded declared size")
		}
	}
	return d.out, nil
}
