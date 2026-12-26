package ha

import (
	"fmt"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
)

const (
	// DefaultASCPosCodes is the sliding-window dictionary size used by HA (31200).
	DefaultASCPosCodes = 31200
	// ArhangelASCPosCodes is the sliding-window dictionary size used by ARHANGEL (31900).
	ArhangelASCPosCodes = 31900

	ascSLCodes = 16
	ascLLCodes = 48
	ascLLLen   = 16
	ascLLBits  = 4
	ascLenCodes = ascSLCodes + ascLLCodes*ascLLLen
	ascLTCodes  = ascSLCodes + ascLLCodes
	ascCTCodes  = 256
	ascPTCodes  = 16
	ascLTStep   = 8
	ascMaxLT    = 750 * ascLTStep
	ascCTStep   = 1
	ascMaxCT    = 1000 * ascCTStep
	ascPTStep   = 24
	ascMaxPT    = 250 * ascPTStep
	ascTTStep   = 40
	ascMaxTT    = 150 * ascTTStep
	ascTTOrd    = 4
	ascTTOMask  = ascTTOrd - 1
	ascLCutoff  = 3 * ascLTStep
	ascCCutoff  = 3 * ascCTStep
	ascCPLen    = 8
	ascLPLen    = 4
)

func tabInit(t []uint16, tl uint16, ival uint16) {
	for i := tl; i < 2*tl; i++ {
		t[i] = ival
	}
	for i, j := tl-1, (tl<<1)-2; i > 0; i, j = i-1, j-2 {
		t[i] = t[j] + t[j+1]
	}
}

func tabScale(t []uint16, tl uint16) {
	for i := int(tl<<1) - 1; i >= int(tl); i-- {
		if t[i] > 1 {
			t[i] >>= 1
		}
	}
	for i, j := tl-1, (tl<<1)-2; i > 0; i, j = i-1, j-2 {
		t[i] = t[j] + t[j+1]
	}
}

func tabUpd(t []uint16, tl, maxt, step, p uint16) {
	for i := p + tl; i > 0; i >>= 1 {
		t[i] += step
	}
	if t[1] >= maxt {
		tabScale(t, tl)
	}
}

func tabZero(t []uint16, tl, p uint16) {
	step := t[p+tl]
	for i := p + tl; i > 0; i >>= 1 {
		t[i] -= step
	}
}

func treeDecode(t []uint16, tl, tv uint16) (sym, lt uint16) {
	l := uint16(2)
	lt = 0
	for {
		if lt+t[l] <= tv {
			lt += t[l]
			l++
		}
		if l >= tl {
			return l - tl, lt
		}
		l <<= 1
	}
}

// DecodeASC decompresses an HA/ARHANGEL method-1 (ASC: LZ77 + adaptive arithmetic)
// stream with the given sliding-window size (posCodes: 31200 for HA, 31900 for ARHANGEL).
func DecodeASC(data []byte, expectedLen int64, posCodes int) ([]byte, error) {
	if posCodes <= 0 || posCodes > 32768 {
		posCodes = DefaultASCPosCodes
	}
	ac := NewACoder(data)

	var ltab [2 * ascLTCodes]uint16
	var eltab [2 * ascLTCodes]uint16
	var ptab [2 * ascPTCodes]uint16
	var ctab [2 * ascCTCodes]uint16
	var ectab [2 * ascCTCodes]uint16
	var ttab [ascTTOrd][2]uint16

	ces := uint16(ascCTStep)
	les := uint16(ascLTStep)
	var ccnt uint16
	var ttcon uint16
	npt := uint16(1)
	pmax := uint16(1)

	for i := 0; i < ascTTOrd; i++ {
		ttab[i][0] = ascTTStep
		ttab[i][1] = ascTTStep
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

	initCap := 0
	if expectedLen >= 0 {
		var err error
		initCap, err = archiveutil.CheckOutputSize(expectedLen, 0)
		if err != nil {
			return nil, err
		}
	}
	dict := make([]byte, posCodes)
	dictPos := 0
	out := make([]byte, 0, initCap)

	emitByte := func(b byte) {
		dict[dictPos] = b
		dictPos++
		if dictPos == posCodes {
			dictPos = 0
		}
		out = append(out, b)
	}

	posCodesU16 := uint16(posCodes)

	for {
		if expectedLen >= 0 && int64(len(out)) > expectedLen+1024 {
			return nil, fmt.Errorf("asc: output exceeded expected length %d", expectedLen)
		}
		i := ttab[ttcon][0] + ttab[ttcon][1]
		tv := ac.ThresholdVal(i + 1)
		if ttab[ttcon][0] > tv {
			ac.In(0, ttab[ttcon][0], i+1)
			ttab[ttcon][0] += ascTTStep
			if i >= ascMaxTT {
				ttScale(ttcon)
			}
			ttcon = (ttcon << 1) & ascTTOMask

			tv = ac.ThresholdVal(ctab[1] + ces)
			var l uint16
			if tv >= ctab[1] {
				if ces == 0 || ectab[1] == 0 {
					return nil, fmt.Errorf("asc: corrupt literal escape in stream")
				}
				ac.In(ctab[1], ctab[1]+ces, ctab[1]+ces)
				tv = ac.ThresholdVal(ectab[1])
				var lt uint16
				l, lt = treeDecode(ectab[:], ascCTCodes, tv)
				ac.In(lt, lt+ectab[ascCTCodes+l], ectab[1])
				tabZero(ectab[:], ascCTCodes, l)
				if ectab[1] != 0 {
					ces += ascCTStep
				} else {
					ces = 0
				}
				lo := uint16(0)
				if l >= ascCPLen {
					lo = l - ascCPLen
				}
				hi := uint16(ascCTCodes - 1)
				if int(l)+ascCPLen < ascCTCodes-1 {
					hi = l + ascCPLen
				}
				for k := lo; k < hi; k++ {
					if ectab[ascCTCodes+k] != 0 {
						tabUpd(ectab[:], ascCTCodes, ascMaxCT, 1, k)
					}
				}
			} else {
				var lt uint16
				l, lt = treeDecode(ctab[:], ascCTCodes, tv)
				ac.In(lt, lt+ctab[ascCTCodes+l], ctab[1]+ces)
			}
			tabUpd(ctab[:], ascCTCodes, ascMaxCT, ascCTStep, l)
			if ctab[ascCTCodes+l] == ascCCutoff {
				if ascCTStep < ces {
					ces -= ascCTStep
				} else {
					ces = 1
				}
			}
			emitByte(byte(l))
			if ccnt < posCodesU16 {
				ccnt++
			}
		} else if i > tv {
			ac.In(ttab[ttcon][0], i, i+1)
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
			tv = ac.ThresholdVal(ptab[1])
			p, lt := treeDecode(ptab[:], ascPTCodes, tv)
			ac.In(lt, lt+ptab[ascPTCodes+p], ptab[1])
			tabUpd(ptab[:], ascPTCodes, ascMaxPT, ascPTStep, p)
			if p > 1 {
				var pw uint16 = 1
				for tmp := p; tmp > 0; tmp-- {
					pw <<= 1
				}
				pw >>= 1
				var lim uint16
				if pw == (pmax >> 1) {
					lim = ccnt - (pmax >> 1)
				} else {
					lim = pw
				}
				if lim == 0 {
					return nil, fmt.Errorf("asc: invalid position range")
				}
				p = ac.ThresholdVal(lim)
				ac.In(p, p+1, lim)
				p += pw
			}

			tv = ac.ThresholdVal(ltab[1] + les)
			var l uint16
			if tv >= ltab[1] {
				if les == 0 || eltab[1] == 0 {
					return nil, fmt.Errorf("asc: corrupt length escape in stream")
				}
				ac.In(ltab[1], ltab[1]+les, ltab[1]+les)
				tv = ac.ThresholdVal(eltab[1])
				l, lt = treeDecode(eltab[:], ascLTCodes, tv)
				ac.In(lt, lt+eltab[ascLTCodes+l], eltab[1])
				tabZero(eltab[:], ascLTCodes, l)
				if eltab[1] != 0 {
					les += ascLTStep
				} else {
					les = 0
				}
				lo := uint16(0)
				if l >= ascLPLen {
					lo = l - ascLPLen
				}
				hi := uint16(ascLTCodes - 1)
				if int(l)+ascLPLen < ascLTCodes-1 {
					hi = l + ascLPLen
				}
				for k := lo; k < hi; k++ {
					if eltab[ascLTCodes+k] != 0 {
						tabUpd(eltab[:], ascLTCodes, ascMaxLT, 1, k)
					}
				}
			} else {
				l, lt = treeDecode(ltab[:], ascLTCodes, tv)
				ac.In(lt, lt+ltab[ascLTCodes+l], ltab[1]+les)
			}
			tabUpd(ltab[:], ascLTCodes, ascMaxLT, ascLTStep, l)
			if ltab[ascLTCodes+l] == ascLCutoff {
				if ascLTStep < les {
					les -= ascLTStep
				} else {
					les = 1
				}
			}

			if l == ascSLCodes-1 {
				l = ascLenCodes - 1
			} else if l >= ascSLCodes {
				sub := ac.ThresholdVal(ascLLLen)
				ac.In(sub, sub+1, ascLLLen)
				l = ((l - ascSLCodes) << ascLLBits) + sub + ascSLCodes - 1
			}
			l += 3
			if ccnt < posCodesU16 {
				if int(ccnt)+int(l) > posCodes {
					ccnt = posCodesU16
				} else {
					ccnt += l
				}
			}

			src := dictPos - int(p) - 1
			if src < 0 {
				src += posCodes
			}
			for k := 0; k < int(l); k++ {
				b := dict[src]
				src++
				if src == posCodes {
					src = 0
				}
				emitByte(b)
			}
		} else {
			ac.In(i, i+1, i+1)
			return out, nil
		}
	}
}
