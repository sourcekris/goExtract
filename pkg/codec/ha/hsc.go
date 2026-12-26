package ha

import (
	"fmt"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
)

const (
	DefaultHSCMaxOrder = 4
	DefaultHSCNumCon   = 10000

	hscMaxOrderCap = 6
	hscIECLim      = 32
	hscNECLim      = 5
	hscNECTLim     = 4
	hscNECMax      = 10
	hscNumCFB      = 32760
	hscEscTh       = 3
	hscMaxTVal     = 8000
	hscRFMIni      = 4
	hscHTLen       = 16384
	hscNil         = 0xffff
	hscEsc         = 256
)

type hscDecoder struct {
	ac        *ACoder
	curcon    [hscMaxOrderCap]byte
	ht        []uint16
	hp        []uint16
	con       [][hscMaxOrderCap]byte
	cl        []byte
	cc        []byte
	ft        []uint16
	fe        []byte
	elp       []uint16
	eln       []uint16
	elf       uint16
	ell       uint16
	rfm       []byte
	fa        []uint16
	fc        []byte
	nb        []uint16
	fcfbl     uint16
	nrel      uint16
	cmask     [256]byte
	cmstack   [256]byte
	cmsp      int
	nec       byte
	iec       [hscMaxOrderCap + 1]byte
	usp       uint16
	cps       [hscMaxOrderCap + 1]uint16
	as        [hscMaxOrderCap + 1]uint16
	dropcnt   int
	initOrder byte
	maxclen   byte
	numCon    uint16
	hrt       [hscHTLen]uint16
	hs        [hscMaxOrderCap + 1]uint16
	cslen     int
}

func newHSCDecoder(data []byte, maxOrder int, numCon int) *hscDecoder {
	if maxOrder < 0 {
		maxOrder = DefaultHSCMaxOrder
	}
	if maxOrder > hscMaxOrderCap {
		maxOrder = hscMaxOrderCap
	}
	if numCon < 1 || numCon >= hscNumCFB {
		numCon = DefaultHSCNumCon
	}

	d := &hscDecoder{
		ac:        NewACoder(data),
		ht:        make([]uint16, hscHTLen),
		hp:        make([]uint16, numCon),
		con:       make([][hscMaxOrderCap]byte, numCon),
		cl:        make([]byte, numCon),
		cc:        make([]byte, numCon),
		ft:        make([]uint16, numCon),
		fe:        make([]byte, numCon),
		elp:       make([]uint16, numCon),
		eln:       make([]uint16, numCon),
		rfm:       make([]byte, numCon),
		fa:        make([]uint16, hscNumCFB),
		fc:        make([]byte, hscNumCFB),
		nb:        make([]uint16, hscNumCFB),
		initOrder: byte(maxOrder),
		maxclen:   byte(maxOrder),
		numCon:    uint16(numCon),
		dropcnt:   numCon / 4,
	}

	d.iec[0] = hscIECLim >> 1
	for i := 1; i <= maxOrder; i++ {
		d.iec[i] = (hscIECLim >> 1) - 1
	}
	for i := 0; i < hscHTLen; i++ {
		d.ht[i] = hscNil
	}
	for i := 0; i < numCon; i++ {
		d.eln[i] = uint16(i + 1)
		d.elp[i] = uint16(i - 1)
		d.cl[i] = 0xff
		d.nb[i] = hscNil
	}
	d.elf = 0
	d.ell = uint16(numCon - 1)
	for i := numCon; i < hscNumCFB-1; i++ {
		d.nb[i] = uint16(i + 1)
	}
	d.nb[hscNumCFB-1] = hscNil
	d.fcfbl = uint16(numCon)

	var z int64 = 10
	for i := 0; i < hscHTLen; i++ {
		h := z / (2147483647 / 16807)
		l := z % (2147483647 / 16807)
		t := 16807*l - (2147483647%16807)*h
		if t > 0 {
			z = t
		} else {
			z = t + 2147483647
		}
		d.hrt[i] = uint16(z) & (hscHTLen - 1)
	}
	return d
}

func (d *hscDecoder) hash(s [hscMaxOrderCap]byte, l byte) uint16 {
	var h uint16
	if l > 0 {
		h = d.hrt[s[0]]
	}
	for i := byte(1); i < l; i++ {
		h = d.hrt[(uint16(s[i])+h)&(hscHTLen-1)]
	}
	return h
}

func (d *hscDecoder) releaseCFBlocks() {
	for {
		for {
			d.nrel++
			if d.nrel == d.numCon {
				d.nrel = 0
			}
			if d.nb[d.nrel] != hscNil {
				break
			}
		}
		inUse := false
		for i := uint16(0); i <= d.usp; i++ {
			if (d.cps[i] & 0x7fff) == d.nrel {
				inUse = true
				break
			}
		}
		if !inUse {
			break
		}
	}

	minFreq := d.fa[d.nrel]
	for i := d.nb[d.nrel]; i != hscNil; i = d.nb[i] {
		if d.fa[i] < minFreq {
			minFreq = d.fa[i]
		}
	}
	minFreq++

	if d.fa[d.nrel] < minFreq {
		i := d.nb[d.nrel]
		for d.fa[i] < minFreq && d.nb[i] != hscNil {
			i = d.nb[i]
		}
		d.fa[d.nrel] = d.fa[i]
		d.fc[d.nrel] = d.fc[i]
		j := d.nb[i]
		d.nb[i] = d.fcfbl
		d.fcfbl = d.nb[d.nrel]
		d.nb[d.nrel] = j
		if j == hscNil {
			d.cc[d.nrel] = 0
			d.ft[d.nrel] = d.fa[d.nrel]
			if d.ft[d.nrel] < hscEscTh {
				d.fe[d.nrel] = 1
			} else {
				d.fe[d.nrel] = 0
			}
			return
		}
	}

	d.fa[d.nrel] /= minFreq
	d.ft[d.nrel] = d.fa[d.nrel]
	if d.ft[d.nrel] < hscEscTh {
		d.fe[d.nrel] = 1
	} else {
		d.fe[d.nrel] = 0
	}
	d.cc[d.nrel] = 0

	j := d.nrel
	for i := d.nb[j]; i != hscNil; {
		if d.fa[i] < minFreq {
			d.nb[j] = d.nb[i]
			d.nb[i] = d.fcfbl
			d.fcfbl = i
			i = d.nb[j]
		} else {
			d.cc[d.nrel]++
			d.fa[i] /= minFreq
			d.ft[d.nrel] += d.fa[i]
			if d.fa[i] < hscEscTh {
				d.fe[d.nrel]++
			}
			j = i
			i = d.nb[i]
		}
	}
}

func (d *hscDecoder) makeContext(conlen byte, c byte) uint16 {
	nc := d.ell
	d.ell = d.elp[nc]
	d.elp[d.elf] = nc
	d.eln[nc] = d.elf
	d.elf = nc

	if d.cl[nc] != 0xff {
		if d.initOrder > 0 && d.cl[nc] == d.initOrder {
			d.dropcnt--
			if d.dropcnt == 0 {
				d.maxclen = d.initOrder - 1
			}
		}
		h := d.hash(d.con[nc], d.cl[nc])
		if d.ht[h] == nc {
			d.ht[h] = d.hp[nc]
		} else {
			p := d.ht[h]
			for d.hp[p] != nc {
				p = d.hp[p]
			}
			d.hp[p] = d.hp[nc]
		}
		if d.nb[nc] != hscNil {
			fp := d.nb[nc]
			for d.nb[fp] != hscNil {
				fp = d.nb[fp]
			}
			d.nb[fp] = d.fcfbl
			d.fcfbl = d.nb[nc]
		}
	}

	d.nb[nc] = hscNil
	d.fe[nc] = 1
	d.ft[nc] = 1
	d.fa[nc] = 1
	d.fc[nc] = c
	d.rfm[nc] = hscRFMIni
	d.cc[nc] = 0
	d.cl[nc] = conlen
	d.con[nc] = d.curcon
	h := d.hash(d.curcon, conlen)
	d.hp[nc] = d.ht[h]
	d.ht[h] = nc
	return nc
}

func (d *hscDecoder) elMoveFront(cp uint16) {
	if cp == d.elf {
		return
	}
	if cp == d.ell {
		d.ell = d.elp[cp]
	} else {
		d.elp[d.eln[cp]] = d.elp[cp]
		d.eln[d.elp[cp]] = d.eln[cp]
	}
	d.elp[d.elf] = cp
	d.eln[cp] = d.elf
	d.elf = cp
}

func (d *hscDecoder) addModel(c byte) {
	for d.usp != 0 {
		d.usp--
		i := d.as[d.usp]
		cp := d.cps[d.usp]
		if (cp & 0x8000) != 0 {
			cp &= 0x7fff
			if d.fcfbl == hscNil {
				d.releaseCFBlocks()
			}
			d.nb[i] = d.fcfbl
			i = d.nb[i]
			d.fcfbl = d.nb[d.fcfbl]
			d.nb[i] = hscNil
			d.fa[i] = 1
			d.fc[i] = c
			d.cc[cp]++
			d.fe[cp]++
		} else {
			d.fa[i]++
			if d.fa[i] == hscEscTh {
				d.fe[cp]--
			}
		}

		d.ft[cp]++
		if (d.fa[i] << 1) < d.ft[cp]/(uint16(d.cc[cp])+1) {
			d.rfm[cp]--
		} else if d.rfm[cp] < hscRFMIni {
			d.rfm[cp]++
		}

		if d.rfm[cp] == 0 || d.ft[cp] >= hscMaxTVal {
			d.rfm[cp]++
			d.fe[cp] = 0
			d.ft[cp] = 0
			for idx := cp; idx != hscNil; idx = d.nb[idx] {
				if d.fa[idx] > 1 {
					d.fa[idx] >>= 1
					d.ft[cp] += d.fa[idx]
					if d.fa[idx] < hscEscTh {
						d.fe[cp]++
					}
				} else {
					d.ft[cp]++
					d.fe[cp]++
				}
			}
		}
	}
}

func (d *hscDecoder) findNext() uint16 {
	for i := d.cslen - 1; i >= 0; i-- {
		k := d.hs[i]
		for cp := d.ht[k]; cp != hscNil; cp = d.hp[cp] {
			if int(d.cl[cp]) == i {
				match := true
				for j := i - 1; j >= 0; j-- {
					if d.curcon[j] != d.con[cp][j] {
						match = false
						break
					}
				}
				if match {
					d.cslen = i
					return cp
				}
			}
		}
	}
	return hscNil
}

func (d *hscDecoder) findLongest() uint16 {
	if d.initOrder >= 1 {
		d.hs[1] = d.hrt[d.curcon[0]]
		for i := byte(2); i <= d.initOrder; i++ {
			d.hs[i] = d.hrt[(uint16(d.curcon[i-1])+d.hs[i-1])&(hscHTLen-1)]
		}
	}
	d.usp = 0
	for d.cmsp > 0 {
		d.cmsp--
		d.cmask[d.cmstack[d.cmsp]] = 0
	}
	d.cslen = int(d.initOrder) + 1
	return d.findNext()
}

func (d *hscDecoder) adjEscapeProb(esc uint16, cp uint16) uint16 {
	if d.ft[cp] == 1 {
		if d.iec[d.cl[cp]] >= (hscIECLim >> 1) {
			return 2
		}
		return 1
	}
	if d.cc[cp] == 255 {
		return 1
	}
	if d.cc[cp] != 0 && ((uint16(d.cc[cp])+1)<<1) >= d.ft[cp] {
		esc = uint16((int32(esc) * int32((uint16(d.cc[cp])+1)<<1)) / int32(d.ft[cp]))
		if uint16(d.cc[cp])+1 == d.ft[cp] {
			esc += (uint16(d.cc[cp]) + 1) >> 1
		}
	}
	if esc == 0 {
		return 1
	}
	return esc
}

func (d *hscDecoder) decodeFirst(cp uint16) int {
	esc := d.adjEscapeProb(uint16(d.fe[cp]), cp)
	tot := d.ft[cp]
	var c uint16 = cp
	var sum, cf uint16

	if d.nec >= hscNECLim {
		var sv uint = 1
		if tot <= hscNECTLim && d.nec == hscNECMax {
			sv = 2
		}
		tot <<= sv
		tv := d.ac.ThresholdVal(tot+esc) >> sv
		for c != hscNil {
			if sum+d.fa[c] <= tv {
				sum += d.fa[c]
			} else {
				cf = d.fa[c] << sv
				break
			}
			c = d.nb[c]
		}
		sum <<= sv
	} else {
		tv := d.ac.ThresholdVal(tot + esc)
		for c != hscNil {
			if sum+d.fa[c] <= tv {
				sum += d.fa[c]
			} else {
				cf = d.fa[c]
				break
			}
			c = d.nb[c]
		}
	}

	d.usp = 1
	if c != hscNil {
		d.ac.In(sum, sum+cf, tot+esc)
		if d.ft[cp] == 1 && d.iec[d.cl[cp]] > 0 {
			d.iec[d.cl[cp]]--
		}
		d.as[0] = c
		d.cps[0] = cp
		outChar := int(d.fc[c])
		if d.nec < hscNECMax {
			d.nec++
		}
		return outChar
	}

	d.ac.In(tot, tot+esc, tot+esc)
	if d.ft[cp] == 1 && d.iec[d.cl[cp]] < hscIECLim {
		d.iec[d.cl[cp]]++
	}
	var lastIdx uint16
	for i := cp; i != hscNil; i = d.nb[i] {
		lastIdx = i
		d.cmstack[d.cmsp] = d.fc[i]
		d.cmsp++
		d.cmask[d.fc[i]] = 1
	}
	d.cps[0] = 0x8000 | cp
	d.as[0] = lastIdx
	d.nec = 0
	return hscEsc
}

func (d *hscDecoder) decodeRest(cp uint16) int {
	var esc, tot uint16
	for i := cp; i != hscNil; i = d.nb[i] {
		if d.cmask[d.fc[i]] == 0 {
			tot += d.fa[i]
			if d.fa[i] < hscEscTh {
				esc++
			}
		}
	}
	esc = d.adjEscapeProb(esc, cp)
	tv := d.ac.ThresholdVal(tot + esc)

	var c uint16 = cp
	var sum, cf uint16
	for c != hscNil {
		if d.cmask[d.fc[c]] == 0 {
			if sum+d.fa[c] <= tv {
				sum += d.fa[c]
			} else {
				cf = d.fa[c]
				break
			}
		}
		c = d.nb[c]
	}

	if c != hscNil {
		d.ac.In(sum, sum+cf, tot+esc)
		if d.ft[cp] == 1 && d.iec[d.cl[cp]] > 0 {
			d.iec[d.cl[cp]]--
		}
		d.as[d.usp] = c
		d.cps[d.usp] = cp
		d.usp++
		d.nec++
		return int(d.fc[c])
	}

	d.ac.In(tot, tot+esc, tot+esc)
	if d.ft[cp] == 1 && d.iec[d.cl[cp]] < hscIECLim {
		d.iec[d.cl[cp]]++
	}
	var lastIdx uint16
	for i := cp; i != hscNil; i = d.nb[i] {
		lastIdx = i
		if d.cmask[d.fc[i]] == 0 {
			d.cmstack[d.cmsp] = d.fc[i]
			d.cmsp++
			d.cmask[d.fc[i]] = 1
		}
	}
	d.cps[d.usp] = 0x8000 | cp
	d.as[d.usp] = lastIdx
	d.usp++
	return hscEsc
}

func (d *hscDecoder) decodeNew() int {
	if d.cmsp >= 257 {
		return hscEsc
	}
	tot := uint16(257 - d.cmsp)
	tv := d.ac.ThresholdVal(tot)
	var sum uint16
	var c int
	for c = 0; c < 256; c++ {
		if d.cmask[c] != 0 {
			continue
		}
		if sum+1 <= tv {
			sum++
		} else {
			break
		}
	}
	d.ac.In(sum, sum+1, tot)
	return c
}

// DecodeHSC decompresses an HA/ARHANGEL method-2 (HSC finite-context PPM +
// arithmetic) stream with configurable maxOrder (0..6, default 4) and context
// table size numCon (1..16000, default 10000).
func DecodeHSC(data []byte, expectedLen int64, maxOrder int, numCon int) ([]byte, error) {
	initCap := 0
	if expectedLen >= 0 {
		var err error
		initCap, err = archiveutil.CheckOutputSize(expectedLen, 0)
		if err != nil {
			return nil, err
		}
	}
	d := newHSCDecoder(data, maxOrder, numCon)
	out := make([]byte, 0, initCap)

	for {
		if expectedLen >= 0 && int64(len(out)) > expectedLen+1024 {
			return nil, fmt.Errorf("hsc: output exceeded expected length %d", expectedLen)
		}
		cp := d.findLongest()
		var ncmin byte
		if cp != hscNil {
			ncmin = d.cl[cp] + 1
		}
		ncmax := d.maxclen + 1

		var c int
		for {
			if cp == hscNil {
				c = d.decodeNew()
				break
			}
			if d.cmsp != 0 {
				c = d.decodeRest(cp)
			} else {
				c = d.decodeFirst(cp)
			}
			if c != hscEsc {
				d.elMoveFront(cp)
				break
			}
			cp = d.findNext()
		}
		if c == hscEsc {
			break
		}
		b := byte(c)
		d.addModel(b)
		for ncmax > ncmin {
			ncmax--
			d.makeContext(ncmax, b)
		}
		out = append(out, b)
		for i := hscMaxOrderCap - 1; i > 0; i-- {
			d.curcon[i] = d.curcon[i-1]
		}
		d.curcon[0] = b
	}

	return out, nil
}
