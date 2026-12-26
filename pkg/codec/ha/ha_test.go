package ha

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
)

// Minimal arithmetic encoder matching acoder.c for ASC/HSC round-trip testing.
type acEncoder struct {
	h    uint16
	l    uint16
	s    int16
	ppat int16
	out  bytes.Buffer
}

func newACEncoder() *acEncoder {
	return &acEncoder{h: 0xffff, ppat: 1}
}

func (e *acEncoder) putBit(b uint16) {
	e.ppat <<= 1
	if b != 0 {
		e.ppat |= 1
	}
	if (e.ppat & 0x100) != 0 {
		e.out.WriteByte(byte(e.ppat & 0xff))
		e.ppat = 1
	}
}

func (e *acEncoder) outSym(low, high, tot uint16) {
	r := uint32(e.h-e.l) + 1
	e.h = uint16(r*uint32(high)/uint32(tot)-1) + e.l
	e.l += uint16(r * uint32(low) / uint32(tot))

	if ((e.h ^ e.l) & 0x8000) == 0 {
		e.putBit(e.l & 0x8000)
		for e.s > 0 {
			e.s--
			e.putBit(^e.l & 0x8000)
		}
		e.l <<= 1
		e.h = (e.h << 1) | 1
		for ((e.h ^ e.l) & 0x8000) == 0 {
			e.putBit(e.l & 0x8000)
			e.l <<= 1
			e.h = (e.h << 1) | 1
		}
	}
	for (e.l&0x4000) != 0 && (e.h&0x4000) == 0 {
		e.s++
		e.l = (e.l << 1) & 0x7fff
		e.h = (e.h << 1) | 0x8001
	}
}

func (e *acEncoder) finish() []byte {
	e.s++
	e.putBit(e.l & 0x4000)
	for e.s > 0 {
		e.s--
		e.putBit(^e.l & 0x4000)
	}
	if e.ppat != 1 {
		for (e.ppat & 0x100) == 0 {
			e.ppat <<= 1
		}
		e.out.WriteByte(byte(e.ppat & 0xff))
	}
	return e.out.Bytes()
}

func encodeASCTest(plain []byte, posCodes uint16) []byte {
	ac := newACEncoder()
	var ltab [2 * ascLTCodes]uint16
	var eltab [2 * ascLTCodes]uint16
	var ptab [2 * ascPTCodes]uint16
	var ctab [2 * ascCTCodes]uint16
	var ectab [2 * ascCTCodes]uint16
	var ttab [ascTTOrd][2]uint16

	ces := uint16(ascCTStep)
	les := uint16(ascLTStep)
	var ccnt, ttcon uint16
	npt, pmax := uint16(1), uint16(1)
	for i := 0; i < ascTTOrd; i++ {
		ttab[i][0], ttab[i][1] = ascTTStep, ascTTStep
	}
	tabInit(ltab[:], ascLTCodes, 0)
	tabInit(eltab[:], ascLTCodes, 1)
	tabInit(ctab[:], ascCTCodes, 0)
	tabInit(ectab[:], ascCTCodes, 1)
	tabInit(ptab[:], ascPTCodes, 0)
	tabUpd(ptab[:], ascPTCodes, ascMaxPT, ascPTStep, 0)

	ttScale := func(con uint16) {
		ttab[con][0] >>= 1
		if ttab[con][0] == 0 {
			ttab[con][0] = 1
		}
		ttab[con][1] >>= 1
		if ttab[con][1] == 0 {
			ttab[con][1] = 1
		}
	}

	codeChar := func(c uint16) {
		i := ttab[ttcon][0] + ttab[ttcon][1]
		ac.outSym(0, ttab[ttcon][0], i+1)
		ttab[ttcon][0] += ascTTStep
		if i >= ascMaxTT {
			ttScale(ttcon)
		}
		ttcon = (ttcon << 1) & ascTTOMask
		cf := ctab[ascCTCodes+c]
		if cf == 0 {
			ac.outSym(ctab[1], ctab[1]+ces, ctab[1]+ces)
			var lt uint16
			for k := ascCTCodes + c; k > 0; k >>= 1 {
				if (k & 1) != 0 {
					lt += ectab[k-1]
				}
				ctab[k] += ascCTStep
			}
			if ctab[1] >= ascMaxCT {
				tabScale(ctab[:], ascCTCodes)
			}
			ac.outSym(lt, lt+ectab[ascCTCodes+c], ectab[1])
			tabZero(ectab[:], ascCTCodes, c)
			if ectab[1] != 0 {
				ces += ascCTStep
			} else {
				ces = 0
			}
			lo := uint16(0)
			if c > ascCPLen {
				lo = c - ascCPLen
			}
			hi := uint16(ascCTCodes - 1)
			if int(c)+ascCPLen < ascCTCodes-1 {
				hi = c + ascCPLen
			}
			for k := lo; k < hi; k++ {
				if ectab[ascCTCodes+k] != 0 {
					tabUpd(ectab[:], ascCTCodes, ascMaxCT, 1, k)
				}
			}
		} else {
			tot := ctab[1] + ces
			var lt uint16
			for k := ascCTCodes + c; k > 0; k >>= 1 {
				if (k & 1) != 0 {
					lt += ctab[k-1]
				}
				ctab[k] += ascCTStep
			}
			if ctab[1] >= ascMaxCT {
				tabScale(ctab[:], ascCTCodes)
			}
			ac.outSym(lt, lt+cf, tot)
		}
		if ctab[ascCTCodes+c] == ascCCutoff {
			if ascCTStep < ces {
				ces -= ascCTStep
			} else {
				ces = 1
			}
		}
		if ccnt < posCodes {
			ccnt++
		}
	}

	codePair := func(length, pos uint16) {
		i := ttab[ttcon][0] + ttab[ttcon][1]
		ac.outSym(ttab[ttcon][0], i, i+1)
		ttab[ttcon][1] += ascTTStep
		if i >= ascMaxTT {
			ttScale(ttcon)
		}
		ttcon = ((ttcon << 1) | 1) & ascTTOMask
		for ccnt > pmax {
			tabUpd(ptab[:], ascPTCodes, ascMaxPT, ascPTStep, npt)
			npt++
			pmax <<= 1
		}
		var j uint16
		for tmp := pos; tmp > 0; tmp >>= 1 {
			j++
		}
		cf := ptab[ascPTCodes+j]
		tot := ptab[1]
		var lt uint16
		for k := ascPTCodes + j; k > 0; k >>= 1 {
			if (k & 1) != 0 {
				lt += ptab[k-1]
			}
			ptab[k] += ascPTStep
		}
		if ptab[1] >= ascMaxPT {
			tabScale(ptab[:], ascPTCodes)
		}
		ac.outSym(lt, lt+cf, tot)
		if pos > 1 {
			pw := uint16(0x8000)
			for (pos & pw) == 0 {
				pw >>= 1
			}
			rem := pos &^ pw
			if pw != (pmax >> 1) {
				ac.outSym(rem, rem+1, pw)
			} else {
				ac.outSym(rem, rem+1, ccnt-(pmax>>1))
			}
		}

		li := length - 3
		var sub uint16 = 0xffff
		if li == ascLenCodes-1 {
			li = ascSLCodes - 1
		} else if li >= ascSLCodes-1 {
			sub = (li - ascSLCodes + 1) & (ascLLLen - 1)
			li = ((li - ascSLCodes + 1) >> ascLLBits) + ascSLCodes
		}
		cf = ltab[ascLTCodes+li]
		if cf == 0 {
			ac.outSym(ltab[1], ltab[1]+les, ltab[1]+les)
			lt = 0
			for k := ascLTCodes + li; k > 0; k >>= 1 {
				if (k & 1) != 0 {
					lt += eltab[k-1]
				}
				ltab[k] += ascLTStep
			}
			if ltab[1] >= ascMaxLT {
				tabScale(ltab[:], ascLTCodes)
			}
			ac.outSym(lt, lt+eltab[ascLTCodes+li], eltab[1])
			tabZero(eltab[:], ascLTCodes, li)
			if eltab[1] != 0 {
				les += ascLTStep
			} else {
				les = 0
			}
			lo := uint16(0)
			if li > ascLPLen {
				lo = li - ascLPLen
			}
			hi := uint16(ascLTCodes - 1)
			if int(li)+ascLPLen < ascLTCodes-1 {
				hi = li + ascLPLen
			}
			for k := lo; k < hi; k++ {
				if eltab[ascLTCodes+k] != 0 {
					tabUpd(eltab[:], ascLTCodes, ascMaxLT, 1, k)
				}
			}
		} else {
			tot = ltab[1] + les
			lt = 0
			for k := ascLTCodes + li; k > 0; k >>= 1 {
				if (k & 1) != 0 {
					lt += ltab[k-1]
				}
				ltab[k] += ascLTStep
			}
			if ltab[1] >= ascMaxLT {
				tabScale(ltab[:], ascLTCodes)
			}
			ac.outSym(lt, lt+cf, tot)
		}
		if ltab[ascLTCodes+li] == ascLCutoff {
			if ascLTStep < les {
				les -= ascLTStep
			} else {
				les = 1
			}
		}
		if sub != 0xffff {
			ac.outSym(sub, sub+1, ascLLLen)
		}
		if ccnt < posCodes {
			ccnt += length
			if ccnt > posCodes {
				ccnt = posCodes
			}
		}
	}

	for i := 0; i < len(plain); {
		if i >= 12 && i+12 <= len(plain) && bytes.Equal(plain[i:i+12], plain[i-12:i]) {
			codePair(12, 11)
			i += 12
		} else {
			codeChar(uint16(plain[i]))
			i++
		}
	}
	tot := ttab[ttcon][0] + ttab[ttcon][1]
	ac.outSym(tot, tot+1, tot+1)
	return ac.finish()
}

func encodeHSCTest(plain []byte, maxOrder, numCon int) []byte {
	d := newHSCDecoder(nil, maxOrder, numCon)
	ac := newACEncoder()

	codeFirst := func(cp uint16, c int) bool {
		var sum, cf uint16
		for i := cp; i != hscNil; i = d.nb[i] {
			if int(d.fc[i]) == c {
				cf = d.fa[i]
				d.as[0] = i
				break
			}
			sum += d.fa[i]
		}
		tot := d.ft[cp]
		esc := d.adjEscapeProb(uint16(d.fe[cp]), cp)
		if d.nec >= hscNECLim {
			if tot <= hscNECTLim && d.nec == hscNECMax {
				tot <<= 2
				sum <<= 2
				cf <<= 2
			} else {
				tot <<= 1
				sum <<= 1
				cf <<= 1
			}
		}
		d.usp = 1
		if cf == 0 {
			ac.outSym(tot, tot+esc, tot+esc)
			var last uint16
			for i := cp; i != hscNil; i = d.nb[i] {
				last = i
				d.cmstack[d.cmsp] = d.fc[i]
				d.cmsp++
				d.cmask[d.fc[i]] = 1
			}
			d.as[0] = last
			d.nec = 0
			if d.ft[cp] == 1 && d.iec[d.cl[cp]] < hscIECLim {
				d.iec[d.cl[cp]]++
			}
			d.cps[0] = 0x8000 | cp
			return false
		}
		ac.outSym(sum, sum+cf, tot+esc)
		if d.nec < hscNECMax {
			d.nec++
		}
		if d.ft[cp] == 1 && d.iec[d.cl[cp]] > 0 {
			d.iec[d.cl[cp]]--
		}
		d.cps[0] = cp
		return true
	}

	codeRest := func(cp uint16, c int) bool {
		var sum, cf, tot, esc uint16
		for i := cp; i != hscNil; i = d.nb[i] {
			if d.cmask[d.fc[i]] == 0 {
				if d.fa[i] < hscEscTh {
					esc++
				}
				if cf == 0 && int(d.fc[i]) == c {
					sum = tot
					cf = d.fa[i]
					d.as[d.usp] = i
				}
				tot += d.fa[i]
			}
		}
		esc = d.adjEscapeProb(esc, cp)
		if cf == 0 {
			ac.outSym(tot, tot+esc, tot+esc)
			var last uint16
			for i := cp; i != hscNil; i = d.nb[i] {
				last = i
				if d.cmask[d.fc[i]] == 0 {
					d.cmstack[d.cmsp] = d.fc[i]
					d.cmsp++
					d.cmask[d.fc[i]] = 1
				}
			}
			d.as[d.usp] = last
			if d.ft[cp] == 1 && d.iec[d.cl[cp]] < hscIECLim {
				d.iec[d.cl[cp]]++
			}
			d.cps[d.usp] = 0x8000 | cp
			d.usp++
			return false
		}
		ac.outSym(sum, sum+cf, tot+esc)
		d.nec++
		if d.ft[cp] == 1 && d.iec[d.cl[cp]] > 0 {
			d.iec[d.cl[cp]]--
		}
		d.cps[d.usp] = cp
		d.usp++
		return true
	}

	codeNew := func(c int) {
		var sum uint16
		tot := uint16(257 - d.cmsp)
		for i := 0; i < c; i++ {
			sum += uint16(1 - d.cmask[i])
		}
		ac.outSym(sum, sum+1, tot)
	}

	codeByte := func(cp uint16, c int) bool {
		if d.cmsp != 0 {
			return codeRest(cp, c)
		}
		return codeFirst(cp, c)
	}

	for _, b := range plain {
		cp := d.findLongest()
		var ncmin byte
		if cp != hscNil {
			ncmin = d.cl[cp] + 1
		}
		ncmax := d.maxclen + 1
		for {
			if cp == hscNil {
				codeNew(int(b))
				break
			}
			if codeByte(cp, int(b)) {
				d.elMoveFront(cp)
				break
			}
			cp = d.findNext()
		}
		d.addModel(b)
		for ncmax > ncmin {
			ncmax--
			d.makeContext(ncmax, b)
		}
		for k := hscMaxOrderCap - 1; k > 0; k-- {
			d.curcon[k] = d.curcon[k-1]
		}
		d.curcon[0] = b
	}
	cp := d.findLongest()
	for cp != hscNil {
		codeByte(cp, hscEsc)
		cp = d.findNext()
	}
	codeNew(hscEsc)
	return ac.finish()
}

func TestASCAndHSCRoundTrip(t *testing.T) {
	ascPlain := []byte(strings.Repeat("HELLO-HA-ASC", 8) + " tail bytes 0123456789!")
	hscPlain := []byte(strings.Repeat("The quick brown fox jumps over the lazy dog. ", 6))

	for _, posCodes := range []int{DefaultASCPosCodes, ArhangelASCPosCodes} {
		comp := encodeASCTest(ascPlain, uint16(posCodes))
		got, err := DecodeASC(comp, int64(len(ascPlain)), posCodes)
		if err != nil {
			t.Fatalf("DecodeASC(posCodes=%d) failed: %v", posCodes, err)
		}
		if !bytes.Equal(got, ascPlain) {
			t.Fatalf("DecodeASC(posCodes=%d) mismatch: got %q", posCodes, string(got))
		}
	}

	for _, tc := range []struct {
		order  int
		numCon int
	}{
		{DefaultHSCMaxOrder, DefaultHSCNumCon},
		{5, 2000},
		{2, 500},
	} {
		comp := encodeHSCTest(hscPlain, tc.order, tc.numCon)
		got, err := DecodeHSC(comp, int64(len(hscPlain)), tc.order, tc.numCon)
		if err != nil {
			t.Fatalf("DecodeHSC(order=%d,numCon=%d) failed: %v", tc.order, tc.numCon, err)
		}
		if !bytes.Equal(got, hscPlain) {
			t.Fatalf("DecodeHSC(order=%d,numCon=%d) mismatch: got %q", tc.order, tc.numCon, string(got))
		}
	}
}

func TestCorruptStreamsAndSizeLimits(t *testing.T) {
	// Size cap check must reject huge origSize before allocating.
	if _, err := DecodeASC([]byte{0}, archiveutil.DefaultMaxMemberBytes+1, DefaultASCPosCodes); !errors.Is(err, archiveutil.ErrSizeLimitExceeded) {
		t.Fatalf("DecodeASC huge size err = %v, want ErrSizeLimitExceeded", err)
	}
	if _, err := DecodeHSC([]byte{0}, archiveutil.DefaultMaxMemberBytes+1, DefaultHSCMaxOrder, DefaultHSCNumCon); !errors.Is(err, archiveutil.ErrSizeLimitExceeded) {
		t.Fatalf("DecodeHSC huge size err = %v, want ErrSizeLimitExceeded", err)
	}

	//Encode a stream that exercises all 256 byte values so ectab[1]==0 and ces==0, then flip trailing bytes
	// to drive ac.v > ac.h into the escape branch (regression test for B1 divide-by-zero panic).
	allBytes := make([]byte, 300)
	for i := range allBytes {
		allBytes[i] = byte(i)
	}
	comp := encodeASCTest(allBytes, ArhangelASCPosCodes)
	for off := len(comp) / 2; off < len(comp); off++ {
		mut := append([]byte(nil), comp...)
		for j := off; j < len(mut); j++ {
			mut[j] = 0xFF
		}
		_, _ = DecodeASC(mut, int64(len(allBytes))+64, ArhangelASCPosCodes)
	}

	hscComp := encodeHSCTest(allBytes, 4, 512)
	for off := len(hscComp) / 2; off < len(hscComp); off++ {
		mut := append([]byte(nil), hscComp...)
		for j := off; j < len(mut); j++ {
			mut[j] = 0xFF
		}
		_, _ = DecodeHSC(mut, int64(len(allBytes))+64, 4, 512)
	}
}
