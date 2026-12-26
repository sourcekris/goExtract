package uha

import (
	"errors"
	"math"
	"sync"
)

const (
	alzInitProb  uint16 = 2048
	alzMaxRecent        = 12
	alzBMNCtx           = 0x420
)

var (
	alzTablesOnce   sync.Once
	alzSseMap       [16385]uint16
	alzDistanceBase [44]uint32
	alzEntryStep    [alzBMNCtx]uint16
	alzEscStep      [alzBMNCtx]uint16
	alzS7BankC      [256]int32
	alzS7BankD      [256]int32
	alzCandBucket9  [512]int32
	alzSelTab2      [256]byte
	alzMMCost       [256]uint32
)

var alzLiteralModeNext = [160]byte{
	16, 16, 16, 16, 17, 17, 17, 17, 20, 20, 20, 20, 18, 18, 18, 19,
	21, 21, 21, 21, 21, 21, 21, 21, 21, 21, 21, 21, 21, 21, 21, 21,
	22, 22, 22, 22, 24, 23, 23, 24, 27, 27, 27, 27, 25, 25, 25, 26,
	28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28,
	29, 29, 29, 29, 29, 29, 29, 29, 30, 30, 30, 30, 30, 30, 30, 30,
	31, 31, 31, 31, 31, 31, 31, 31, 31, 31, 31, 31, 31, 31, 31, 31,
	0, 0, 0, 0, 1, 2, 2, 3, 4, 4, 7, 7, 5, 5, 5, 6,
	8, 8, 8, 8, 8, 9, 12, 12, 12, 13, 13, 14, 15, 10, 10, 11,
	0, 0, 0, 0, 1, 3, 0, 0, 2, 6, 0, 0, 5, 7, 0, 0,
	4, 12, 0, 0, 9, 11, 0, 0, 10, 14, 0, 0, 13, 15, 0, 0,
}

var alzFullDistanceNext = [128]byte{
	0, 0, 0, 0, 1, 3, 0, 0, 2, 6, 0, 0, 5, 7, 0, 0,
	4, 12, 0, 0, 9, 11, 0, 0, 10, 14, 0, 0, 13, 15, 0, 0,
	8, 32, 0, 0, 17, 19, 0, 0, 18, 22, 0, 0, 21, 23, 0, 0,
	20, 28, 0, 0, 25, 27, 0, 0, 26, 30, 0, 0, 29, 31, 0, 0,
	24, 40, 0, 0, 33, 35, 0, 0, 34, 38, 0, 0, 37, 39, 0, 0,
	36, 44, 0, 0, 41, 43, 0, 0, 42, 0, 0, 0, 0, 2, 0, 4,
	0, 0, 3, 8, 0, 0, 5, 7, 0, 0, 6, 10, 0, 0, 9, 0,
	0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 3, 5, 0, 0, 2, 8,
}

var alzShortDistanceNext = [64]byte{
	0, 0, 0, 2, 0, 4, 0, 0, 3, 8, 0, 0, 5, 7, 0, 0,
	6, 10, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0,
	3, 5, 0, 0, 2, 8, 0, 0, 7, 9, 0, 0, 6, 18, 0, 0,
	11, 13, 0, 0, 12, 16, 0, 0, 15, 17, 0, 0, 14, 30, 0, 0,
}

var alzLengthNext = [514]byte{
	0, 0, 0, 0, 0, 4, 0, 0, 3, 5, 0, 0, 2, 8, 0, 0,
	7, 9, 0, 0, 6, 18, 0, 0, 11, 13, 0, 0, 12, 16, 0, 0,
	15, 17, 0, 0, 14, 30, 0, 0, 19, 21, 0, 0, 20, 26, 0, 0,
	23, 25, 0, 0, 24, 28, 0, 0, 27, 29, 0, 0, 22, 62, 0, 0,
	31, 33, 0, 0, 32, 36, 0, 0, 35, 37, 0, 0, 34, 42, 0, 0,
	39, 41, 0, 0, 40, 44, 0, 0, 43, 45, 0, 0, 38, 54, 0, 0,
	47, 49, 0, 0, 48, 52, 0, 0, 51, 53, 0, 0, 50, 58, 0, 0,
	55, 57, 0, 0, 56, 60, 0, 0, 59, 61, 0, 0, 46, 254, 0, 0,
	63, 65, 0, 0, 64, 68, 0, 0, 67, 69, 0, 0, 66, 74, 0, 0,
	71, 73, 0, 0, 72, 76, 0, 0, 75, 77, 0, 0, 70, 86, 0, 0,
	79, 81, 0, 0, 80, 84, 0, 0, 83, 85, 0, 0, 82, 90, 0, 0,
	87, 89, 0, 0, 88, 92, 0, 0, 91, 93, 0, 0, 78, 110, 0, 0,
	95, 97, 0, 0, 96, 100, 0, 0, 99, 101, 0, 0, 98, 106, 0, 0,
	103, 105, 0, 0, 104, 108, 0, 0, 107, 109, 0, 0, 102, 118, 0, 0,
	111, 113, 0, 0, 112, 116, 0, 0, 115, 117, 0, 0, 114, 122, 0, 0,
	119, 121, 0, 0, 120, 124, 0, 0, 123, 125, 0, 0, 94, 190, 0, 0,
	127, 129, 0, 0, 128, 132, 0, 0, 131, 133, 0, 0, 130, 138, 0, 0,
	135, 137, 0, 0, 136, 140, 0, 0, 139, 141, 0, 0, 134, 150, 0, 0,
	143, 145, 0, 0, 144, 148, 0, 0, 147, 149, 0, 0, 146, 154, 0, 0,
	151, 153, 0, 0, 152, 156, 0, 0, 155, 157, 0, 0, 142, 174, 0, 0,
	159, 161, 0, 0, 160, 164, 0, 0, 163, 165, 0, 0, 162, 170, 0, 0,
	167, 169, 0, 0, 168, 172, 0, 0, 171, 173, 0, 0, 166, 182, 0, 0,
	175, 177, 0, 0, 176, 180, 0, 0, 179, 181, 0, 0, 178, 186, 0, 0,
	183, 185, 0, 0, 184, 188, 0, 0, 187, 189, 0, 0, 158, 222, 0, 0,
	191, 193, 0, 0, 192, 196, 0, 0, 195, 197, 0, 0, 194, 202, 0, 0,
	199, 201, 0, 0, 200, 204, 0, 0, 203, 205, 0, 0, 198, 214, 0, 0,
	207, 209, 0, 0, 208, 212, 0, 0, 211, 213, 0, 0, 210, 218, 0, 0,
	215, 217, 0, 0, 216, 220, 0, 0, 219, 221, 0, 0, 206, 238, 0, 0,
	223, 225, 0, 0, 224, 228, 0, 0, 227, 229, 0, 0, 226, 234, 0, 0,
	231, 233, 0, 0, 232, 236, 0, 0, 235, 237, 0, 0, 230, 246, 0, 0,
	239, 241, 0, 0, 240, 244, 0, 0, 243, 245, 0, 0, 242, 250, 0, 0,
	247, 249, 0, 0, 248, 252, 0, 0, 251, 253, 0, 0, 126, 0, 0, 0,
	0, 0,
}

var alzDistanceSpan = [44]uint32{
	1, 2, 4, 8, 16, 32, 32, 32, 64, 64, 128, 128, 256, 256, 512, 512,
	1024, 1024, 2048, 2048, 4096, 4096, 8192, 8192, 16384, 16384, 32768, 32768, 65536, 65536, 131072, 131072,
	262144, 262144, 524288, 524288, 1048576, 1048576, 2097152, 2097152, 4194304, 4194304, 8388608, 8388608,
}

var (
	alzSelectorPrimaryKind   = [11]uint32{1, 1, 2, 3, 4, 1, 1, 2, 2, 4, 0}
	alzSelectorSecondaryBase = [11]uint32{0, 769, 801, 833, 929, 993, 997, 1001, 1009, 1012, 0}
	alzSelectorLiteralBias   = [11]byte{0, 0, 8, 16, 24, 0, 0, 0, 0, 0, 0}
	alzTokenSeedNormal       = [6]uint16{0, 1, 34, 45, 57, 101}
	alzTokenSeedRepeat       = [6]uint16{0, 1, 28, 78, 89, 100}
	alzSelTab16              = [16]byte{0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0}
	alzCandMask              = [6]int32{127, 127, 127, 127, 7, 3}
)

var alzS3Tab = [256]byte{
	0, 1, 2, 3, 4, 5, 6, 7, 7, 8, 8, 9, 9, 10, 10, 10,
	11, 11, 11, 11, 11, 12, 12, 12, 12, 12, 12, 12, 12, 13, 13, 13,
	13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 14, 14, 14, 14, 14, 14,
	14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 15,
	15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15,
	15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15,
	15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15,
	15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15,
	17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
	17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
	17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
	17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
	17, 17, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18,
	18, 18, 18, 18, 18, 18, 18, 19, 19, 19, 19, 19, 19, 19, 19, 19,
	19, 19, 19, 19, 20, 20, 20, 20, 20, 20, 20, 20, 21, 21, 21, 21,
	21, 22, 22, 22, 23, 23, 24, 24, 25, 25, 26, 27, 28, 29, 30, 31,
}

func alzCandByteA(b byte) int32 {
	if b <= 128 {
		return int32(b) >> 2
	}
	return int32(256-int(b)) >> 2
}

func alzCandByteB(b byte) int32 {
	if b <= 128 {
		return int32(b) >> 4
	}
	return int32(256-int(b)) >> 4
}

func alzISqrt(x int) int {
	r := 0
	for (r+1)*(r+1) <= x {
		r++
	}
	return r
}

func alzBucket(thr []int, i int) int {
	res := 0
	for v, t := range thr {
		if t <= i {
			res = v
		}
	}
	return res
}

func alzInitTables() {
	alzTablesOnce.Do(func() {
		log2 := math.Log(2.0)
		alzSseMap[0] = 0
		for i := 1; i <= 16384; i++ {
			alzSseMap[i] = uint16(65520 - int(math.Ceil(4680.0*math.Log(float64(i))/log2)))
		}
		for i := 0; i < 44; i++ {
			if i < 6 {
				alzDistanceBase[i] = 1 << uint(i)
			} else {
				k := 6 + (i-6)/2
				if ((i - 6) & 1) == 0 {
					alzDistanceBase[i] = 1 << uint(k)
				} else {
					alzDistanceBase[i] = 3 << uint(k-1)
				}
			}
		}
		for i := 0; i <= 1008; i++ {
			alzEntryStep[i] = 32
		}
		for i := 1009; i <= 1016; i++ {
			alzEntryStep[i] = 10
		}
		alzEntryStep[1017] = 65281
		alzEntryStep[1020] = 256
		alzEntryStep[1021] = 65280
		alzEntryStep[1022] = 2

		for i := 0; i < alzBMNCtx; i++ {
			alzEscStep[i] = 8
		}
		for i := 512; i <= 992; i++ {
			alzEscStep[i] = 16
		}
		alzEscStep[768] = 6
		for i := 1017; i < alzBMNCtx; i++ {
			alzEscStep[i] = 32
		}

		for i := 0; i < 256; i++ {
			k := i
			if 256-i < k {
				k = 256 - i
			}
			alzS7BankC[i] = int32(k >> 3)
			alzS7BankD[i] = int32(k >> 6)
		}
		for i := 0; i < 512; i++ {
			k := i
			if 512-i < k {
				k = 512 - i
			}
			if k == 0 {
				alzCandBucket9[i] = 0
			} else {
				alzCandBucket9[i] = int32(alzISqrt(k-1) + 1)
			}
		}

		var fib [9]int
		fib[0], fib[1] = 1, 1
		for i := 2; i <= 8; i++ {
			fib[i] = fib[i-1] + fib[i-2]
		}
		var t2 [16]int
		t2[0] = 0
		for v := 1; v <= 8; v++ {
			t2[v] = t2[v-1] + fib[v]
		}
		t2[9] = 170
		for v := 10; v <= 15; v++ {
			t2[v] = t2[v-1] + fib[8-(v-10)]
		}
		for i := 0; i < 256; i++ {
			alzSelTab2[i] = byte(alzBucket(t2[:], i))
		}

		var rthr [13]int
		for v := 0; v <= 5; v++ {
			rthr[v] = v
		}
		rthr[6] = 7
		for v := 7; v <= 12; v++ {
			rthr[v] = rthr[v-1] + fib[v-4]
		}
		var fthr [11]int
		fthr[0] = 166
		for v := 1; v <= 9; v++ {
			fthr[v] = fthr[v-1] + fib[9-v]
		}
		fthr[10] = fthr[9] + 1
		for i := 0; i < 256; i++ {
			if i < 91 {
				alzMMCost[i] = uint32(alzBucket(rthr[:], i))
			} else if i <= 165 {
				alzMMCost[i] = 12
			} else {
				alzMMCost[i] = uint32(11 - alzBucket(fthr[:], i))
			}
		}
	})
}

type alzState struct {
	lastByte          byte
	prevByte          byte
	prevDelta         byte
	matchFlagByte     byte
	literalMode       byte
	repeatRun         uint32
	outputPos         uint32
	windowPos         uint32
	rollingHistory    uint32
	lastMatchTail     byte
	rangeModelEpoch   uint32
	escapeSelector    byte
	escapeChanged     bool
	escapeModelFlag   byte
	escapeLiteralBias byte
	sidePrimary       uint32
	sideSecondary     uint32
	sideBias          byte
	sideDir           byte
	bmSideActive      bool
	sideModCount      uint32
	slotHash          [16]uint32
	slotHash74        [16]uint32
	slotHash78        [16]uint32
	slotDir           [16]byte

	mmHist      [10][5]int32
	mmCoef      [10][5]int32
	mmLast      [10]int32
	mmDelta     [10]int32
	mmAcc       [10][11]int32
	mmCost5c    [10]int32
	mmCost60    [10]int32
	mmCost64    [10]int32
	mmCost68    [10]int32
	mmCounter   [10]uint32
	mmGlobal    int32
	mmGlobal2   int32
	mmPrevScore int32
	mmOutCount  uint32

	candAcc   [124]int32
	deltaRing [128]int32
	candScore [6]int32
	candBest0 int32
	candBest1 int32
	candBest2 int32
	candCur   int32
	candPrev  int32
	resBank   [6][257]int32

	s3Counter      [8]int32
	s3PredTab      [8]byte
	s3Streak       int32
	s3Idx          byte
	s3Active       byte
	s3DirSaved     byte
	recentDistance [alzMaxRecent]uint32
}

type alzDec struct {
	rc       uhaRC
	dictSize uint32
	dictMask uint32
	st       alzState
	window   []byte
	out      []byte

	tokenClass   [66][6]uint16
	tokenHistory [65536]byte

	bmTree     [alzBMNCtx][256]uint16
	bmFreq     [alzBMNCtx][256]uint16
	bmEW       [alzBMNCtx]uint16
	bmCounter  [alzBMNCtx]uint32
	bmMixer    uint32
	bmAcc80    uint32
	bmAcc8c    uint32
	bmAcc90    uint32
	bmTable    [256]uint32
	bmPCounter byte
	bmFlag     byte
	bmPredB    byte
	bmEscCtx   int

	mSlotShort [64]uint16
	mSlotLong  [64]uint16
	mLowBit    uint16
	mLength    [8192]uint16
	mLenPred   [0x40000]byte
}

func alzMMW(v int32) int32 {
	i := v & 0xFFF
	if i <= 0x800 {
		return i
	}
	return 0x1000 - i
}

func alzSext8(b byte) int32 {
	if (b & 0x80) != 0 {
		return int32(b) - 256
	}
	return int32(b)
}

func (d *alzDec) putByte(b byte) {
	if int(d.st.outputPos) < len(d.out) {
		d.out[d.st.outputPos] = b
	}
	d.window[d.st.windowPos&d.dictMask] = b
	d.st.outputPos++
	d.st.windowPos = (d.st.windowPos + 1) & d.dictMask
	d.st.rollingHistory = (d.st.rollingHistory << 8) | uint32(b)
	d.st.prevDelta = b - d.st.lastByte
	d.st.prevByte = d.st.lastByte
	d.st.lastByte = b
}

func (d *alzDec) prevByte(distance uint32) byte {
	if distance == 0 {
		distance = 1
	}
	return d.window[(d.st.windowPos-distance)&d.dictMask]
}

func (d *alzDec) copyMatch(distance, count uint32) {
	for i := uint32(0); i < count; i++ {
		b := d.prevByte(distance)
		d.putByte(b)
		if d.st.escapeSelector != 0 {
			d.sidePostUpdate(b)
		}
	}
}

func (d *alzDec) srcAfterMatch(dist, count, winPosBefore uint32) byte {
	if dist == 0 {
		dist = 1
	}
	start := (winPosBefore - dist) & d.dictMask
	return d.window[(start+count)&d.dictMask]
}

func (d *alzDec) bmGetThreshold(total uint32) uint32 {
	if total == 0 {
		d.rc.corrupt = true
		return 0
	}
	d.rc.rng /= total
	if d.rc.rng == 0 {
		d.rc.corrupt = true
		return 0
	}
	return d.rc.code / d.rc.rng
}

func (d *alzDec) bmRemove(low, width uint32) {
	d.rc.code -= low * d.rc.rng
	d.rc.rng *= width
	d.rc.normalize()
}

func (d *alzDec) bmSSE(width, total uint32) {
	if total == 0 {
		d.rc.corrupt = true
		return
	}
	idx := ((width & 0xFFFF) << 14) / total
	if idx > 16384 {
		idx = 16384
	}
	d.bmMixer += uint32(alzSseMap[idx])
}

func (d *alzDec) bmFenwickAdd(ctx, sym int, step uint16) {
	al := (sym + 1) & 0xFF
	for al != 0 {
		d.bmTree[ctx][al] += step
		al = (al + (al & (-al & 0xFF))) & 0xFF
	}
	d.bmTree[ctx][0] += step
}

func (d *alzDec) bmRebuildFenwick(ctx int) {
	f := &d.bmFreq[ctx]
	t := &d.bmTree[ctx]
	var pre [257]uint32
	for i := 0; i < 256; i++ {
		pre[i+1] = pre[i] + uint32(f[i])
	}
	t[0] = uint16(pre[256])
	for i := 1; i < 256; i++ {
		t[i] = uint16(pre[i] - pre[i-(i&-i)])
	}
}

func (d *alzDec) bmCtxTotal(c int) uint16 {
	r := d.bmTree[c][0]
	if d.bmFlag != 0 {
		r -= d.bmFreq[c][d.bmPredB]
	}
	return r
}

func (d *alzDec) bmInContext(c int, bx, threshold, sseTotal uint32) int {
	rem := (bx - threshold) & 0xFFFF
	baseIdx := uint32(0)
	step := uint32(0x80)
	predActive := d.bmFlag != 0
	var ebpIdx uint32
	var predFreq uint32
	if predActive {
		ebpIdx = uint32(d.bmPredB)
		predFreq = uint32(d.bmFreq[c][d.bmPredB])
	}
	for step != 0 {
		nodeVal := uint32(d.bmTree[c][baseIdx+step])
		if predActive && (baseIdx+step) > ebpIdx {
			if nodeVal < (rem + predFreq) {
				baseIdx += step
				rem = (rem - ((nodeVal - predFreq) & 0xFFFF)) & 0xFFFF
				predActive = false
			}
		} else {
			if rem > nodeVal {
				baseIdx += step
				rem = (rem - nodeVal) & 0xFFFF
			}
		}
		step >>= 1
	}
	sym := int(baseIdx)
	high := (rem + threshold) & 0xFFFF
	fsym := uint32(d.bmFreq[c][sym])
	low := high - fsym
	d.bmSSE(high-low, sseTotal)
	d.bmRemove(low, high-low)
	return sym
}

func (d *alzDec) bmDecodeFromContexts(ctx, ctx2 int) int {
	bx := uint32(d.bmCtxTotal(ctx))
	if bx != 0 {
		combined := (bx + uint32(d.bmEW[ctx])) & 0xFFFF
		th := d.bmGetThreshold(combined)
		if th < bx {
			return d.bmInContext(ctx, bx, th, combined)
		}
		d.bmSSE(combined-bx, combined)
		d.bmRemove(bx, combined-bx)

		f := &d.bmFreq[ctx]
		w := &d.bmFreq[ctx2]
		var g [256]uint16
		var exclSum, gsum uint32
		for s := 0; s < 256; s++ {
			if f[s] != 0 {
				exclSum += uint32(w[s])
			} else {
				g[s] = w[s]
				gsum += uint32(w[s])
			}
		}
		if d.bmFlag != 0 && f[d.bmPredB] == 0 {
			stp := uint32(g[d.bmPredB])
			exclSum += stp
			gsum -= stp
			g[d.bmPredB] = 0
		}
		escTotal := (uint32(d.bmTree[ctx2][0]) - exclSum) & 0xFFFF
		if escTotal == 0 {
			d.rc.corrupt = true
			return 0
		}
		th2 := d.bmGetThreshold(escTotal)
		var acc uint32
		if gsum <= 0xFFFF {
			for s := 255; s >= 0; s-- {
				stp := uint32(g[s])
				if th2 < acc+stp {
					d.bmSSE(stp, escTotal)
					d.bmRemove(acc, stp)
					return s
				}
				acc += stp
			}
		} else {
			for s := 255; s >= 0; s-- {
				stp := uint32(g[s])
				if th2 < acc+stp {
					d.bmSSE(stp, escTotal)
					d.bmRemove(acc, stp)
					return s
				}
				acc = (acc + stp) & 0xFFFF
			}
		}
		d.rc.corrupt = true
		return 0
	}
	bx2 := uint32(d.bmCtxTotal(ctx2))
	if bx2 == 0 {
		d.rc.corrupt = true
		return 0
	}
	th := d.bmGetThreshold(bx2)
	return d.bmInContext(ctx2, bx2, th, bx2)
}

func (d *alzDec) bmRescaleEntry(ctx int) {
	for s := 0; s < 256; s++ {
		if d.bmFreq[ctx][s] > 0x10 {
			d.bmFreq[ctx][s] >>= 1
		} else {
			d.bmFreq[ctx][s] = 0
		}
	}
	d.bmRebuildFenwick(ctx)
	newEW := (d.bmEW[ctx] + 1) >> 1
	d.bmEW[ctx] = newEW
	total := uint32(d.bmTree[ctx][0])
	if ctx < 0x300 {
		d.bmCounter[ctx] = (total + uint32(newEW)) << 6
	} else {
		d.bmCounter[ctx] = (total + uint32(newEW)) << 8
	}
}

func (d *alzDec) bmRescaleCtx2(ctx int) {
	for s := 0; s < 256; s++ {
		d.bmFreq[ctx][s] = (d.bmFreq[ctx][s] + 1) >> 1
	}
	d.bmRebuildFenwick(ctx)
}

func (d *alzDec) bmEscapeIncrement(innerCtx, sym int) {
	ctx2 := d.bmEscCtx
	step2 := alzEscStep[innerCtx]
	d.bmFreq[ctx2][sym] += step2
	d.bmFenwickAdd(ctx2, sym, step2)
	if d.bmTree[ctx2][0] >= 0x4000 {
		d.bmRescaleCtx2(ctx2)
	}
}

func (d *alzDec) bmUpdate(ctx, sym int) {
	ctx2 := d.bmEscCtx
	step1 := alzEntryStep[ctx]
	step2 := alzEscStep[ctx]
	newCtr := d.bmCounter[ctx] - (uint32(d.bmFreq[ctx][sym]) + uint32(d.bmEW[ctx]))
	if d.bmFreq[ctx][sym] == 0 {
		d.bmFreq[ctx2][sym] += step2
		d.bmFenwickAdd(ctx2, sym, step2)
		if d.bmTree[ctx2][0] >= 0x4000 {
			d.bmRescaleCtx2(ctx2)
		}
		d.bmEW[ctx] += step1
	}
	d.bmFreq[ctx][sym] += step1
	d.bmFenwickAdd(ctx, sym, step1)
	d.bmCounter[ctx] = newCtr
	if uint32(d.bmEW[ctx])+uint32(d.bmTree[ctx][0]) >= 0x4000 || (newCtr&0x80000000) != 0 {
		d.bmRescaleEntry(ctx)
	}
}

func (d *alzDec) bmKnownMap(c, sym, excludeCtx int) uint32 {
	t := uint32(d.bmTree[c][0])
	if c < 0x3F9 {
		t = (t + uint32(d.bmEW[c])) & 0xFFFF
	}
	if excludeCtx >= 0 {
		var sum uint32
		for i := 0; i < 256; i++ {
			if d.bmFreq[excludeCtx][i] != 0 {
				sum += uint32(d.bmFreq[c][i])
			}
		}
		t = (t - sum) & 0xFFFF
	}
	if d.bmFlag != 0 && (excludeCtx < 0 || d.bmFreq[excludeCtx][d.bmPredB] == 0) {
		t = (t - uint32(d.bmFreq[c][d.bmPredB])) & 0xFFFF
	}
	if t == 0 {
		return 0
	}
	idx := (uint32(d.bmFreq[c][sym]) << 14) / t
	if idx > 16384 {
		idx = 16384
	}
	return uint32(alzSseMap[idx])
}

func (d *alzDec) bmSSEEval(ctx, sym int) uint32 {
	if d.bmFreq[ctx][sym] != 0 {
		return d.bmKnownMap(ctx, sym, -1)
	}
	tadj := uint32(d.bmTree[ctx][0])
	if d.bmFlag != 0 {
		tadj = (tadj - uint32(d.bmFreq[ctx][d.bmPredB])) & 0xFFFF
	}
	ctx2 := d.bmEscCtx
	if tadj != 0 {
		ewc := uint32(d.bmEW[ctx])
		idx := (ewc << 14) / (ewc + tadj)
		if idx > 16384 {
			idx = 16384
		}
		return uint32(alzSseMap[idx]) + d.bmKnownMap(ctx2, sym, ctx)
	}
	return d.bmKnownMap(ctx2, sym, -1)
}

func (d *alzDec) bmPredTail(mixer uint32, doAcc80, doAcc90 bool) {
	if doAcc80 {
		d.bmTable[d.bmPCounter] = mixer
		d.bmAcc80 += mixer
	}
	if doAcc90 {
		d.bmAcc90 = ((d.bmAcc90 * 31) >> 5) + mixer
	}
	d.bmAcc8c = ((d.bmAcc8c * 31) >> 5) + mixer
}

func (d *alzDec) ssePredSym(rawSym int) int {
	if d.st.bmSideActive {
		if d.st.sideDir == 0 {
			return int(byte(int(d.st.sideBias) + rawSym))
		}
		return int(byte(int(d.st.sideBias) - rawSym))
	}
	return rawSym
}

func (d *alzDec) bmDecodeLiteral(ctx, ctx2 int) int {
	d.bmEscCtx = ctx2
	d.bmPCounter++
	acc := d.bmAcc80 - d.bmTable[d.bmPCounter]
	d.bmAcc80 = acc
	d.bmMixer = 0
	savedFlag := d.bmFlag
	var sym int
	if acc < 0x6D4250 || acc >= 0xFEFF01 {
		sym = d.bmDecodeFromContexts(ctx, ctx2)
		decodeMix := d.bmMixer
		d.bmUpdate(ctx, sym)
		d.bmPredTail(decodeMix, true, true)
	} else if acc < 0x91ADC0 {
		if d.bmAcc90 >= d.bmAcc8c {
			sym = d.bmDecodeFromContexts(ctx, ctx2)
			decodeMix := d.bmMixer
			d.bmMixer = 0
			d.bmEscCtx = 0x402
			d.bmFlag = 0
			sseSym := d.ssePredSym(sym)
			sec := d.bmSSEEval(0x300, sseSym)
			d.bmEscapeIncrement(0x300, sseSym)
			d.bmAcc90 = ((d.bmAcc90 * 31) >> 5) + sec
			d.bmEscCtx = ctx2
			d.bmUpdate(ctx, sym)
			d.bmPredTail(decodeMix, true, false)
		} else {
			d.bmFlag = 0
			d.bmEscCtx = 0x402
			sym = d.bmDecodeFromContexts(0x300, 0x402)
			decodeMix := d.bmMixer
			d.bmTable[d.bmPCounter] = decodeMix
			d.bmAcc80 += decodeMix
			d.bmFlag = savedFlag
			d.bmEscCtx = ctx2
			d.bmMixer = 0
			var sseSym int
			if d.st.bmSideActive {
				if d.st.sideDir == 0 {
					sseSym = int(byte(sym - int(d.st.sideBias)))
				} else {
					sseSym = int(byte(int(d.st.sideBias) - sym))
				}
			} else {
				sseSym = sym
			}
			sec := d.bmSSEEval(ctx, sseSym)
			d.bmEscCtx = 0x402
			d.bmEscapeIncrement(0x300, sym)
			d.bmAcc90 = ((d.bmAcc90 * 31) >> 5) + decodeMix
			d.bmEscCtx = ctx2
			d.bmUpdate(ctx, sseSym)
			d.bmPredTail(sec, false, false)
			sym = sseSym
		}
	} else {
		sym = int(d.bmGetThreshold(0x100) & 0xFF)
		d.bmRemove(uint32(sym), 1)
		d.bmMixer = 0
		decodeMix := d.bmSSEEval(ctx, sym)
		d.bmUpdate(ctx, sym)
		d.bmPredTail(decodeMix, true, true)
	}
	return sym
}

func (d *alzDec) decodeLiteral() byte {
	last := int(d.st.lastByte)
	prev := int(d.st.prevByte)
	var ctx, ctx2 int
	if !d.st.escapeChanged {
		ctx = last
		if (last & 0xC0) == (prev & 0xC0) {
			ctx += 0x100
		}
		ctx2 = ((last & 0xE0) >> 5) + 0x3F9
	} else {
		ctx = last + 0x200
		ctx2 = 0x401
	}
	d.st.bmSideActive = false
	return byte(d.bmDecodeLiteral(ctx, ctx2))
}

func (d *alzDec) sideDecodeLiteral() byte {
	ctx := int(d.st.sideSecondary)
	ctx2 := 0x402 + int(d.st.escapeSelector)
	bias := d.st.sideBias
	if d.bmFlag != 0 {
		if d.st.sideDir == 0 {
			d.bmPredB = d.bmPredB - bias
		} else {
			d.bmPredB = bias - d.bmPredB
		}
	}
	d.st.bmSideActive = true
	decoded := byte(d.bmDecodeLiteral(ctx, ctx2))
	if d.st.sideDir == 0 {
		return bias + decoded
	}
	return bias - decoded
}

func (d *alzDec) mmSlotUpdate(s int, outByte, deltaByte byte) {
	st := &d.st
	st.slotDir[s] = st.sideDir
	outS := alzSext8(outByte)
	baseVal := alzSext8(byte(st.mmPrevScore-outS)) * 16

	st.mmAcc[s][0] += alzMMW(baseVal)
	st.mmAcc[s][1] += alzMMW(baseVal - st.mmHist[s][0])
	st.mmAcc[s][2] += alzMMW(baseVal + st.mmHist[s][0])
	st.mmAcc[s][3] += alzMMW(baseVal - st.mmHist[s][1])
	st.mmAcc[s][4] += alzMMW(baseVal + st.mmHist[s][1])
	st.mmAcc[s][5] += alzMMW(baseVal - st.mmHist[s][2])
	st.mmAcc[s][6] += alzMMW(baseVal + st.mmHist[s][2])
	st.mmAcc[s][7] += alzMMW(baseVal - st.mmHist[s][3])
	st.mmAcc[s][8] += alzMMW(baseVal + st.mmHist[s][3])
	st.mmAcc[s][9] += alzMMW(baseVal - st.mmGlobal)
	st.mmAcc[s][10] += alzMMW(baseVal + st.mmGlobal)

	st.mmCost5c[s] += int32(alzMMCost[byte(st.mmPrevScore-outS)])
	st.mmCost60[s] += int32(alzMMCost[byte(st.mmLast[s]-outS)])
	st.mmDelta[s] = alzSext8(byte(outS - st.mmLast[s]))
	st.mmGlobal = st.mmDelta[s]
	st.mmCounter[s]++
	st.mmLast[s] = outS

	if (st.mmCounter[s] & 0xF) == 0 {
		minV := st.mmAcc[s][0]
		k := 0
		st.mmAcc[s][0] = 0
		for i := 1; i <= 10; i++ {
			v := st.mmAcc[s][i]
			if minV > v {
				minV = v
				k = i
			}
			st.mmAcc[s][i] = 0
		}
		switch k - 1 {
		case 0:
			if st.mmCoef[s][0] > -0x20 {
				st.mmCoef[s][0]--
			}
		case 1:
			if st.mmCoef[s][0] < 0x20 {
				st.mmCoef[s][0]++
			}
		case 2:
			if st.mmCoef[s][1] > -0x20 {
				st.mmCoef[s][1]--
			}
		case 3:
			if st.mmCoef[s][1] < 0x20 {
				st.mmCoef[s][1]++
			}
		case 4:
			if st.mmCoef[s][2] > -0x20 {
				st.mmCoef[s][2]--
			}
		case 5:
			if st.mmCoef[s][2] < 0x20 {
				st.mmCoef[s][2]++
			}
		case 6:
			if st.mmCoef[s][3] > -0x20 {
				st.mmCoef[s][3]--
			}
		case 7:
			if st.mmCoef[s][3] < 0x20 {
				st.mmCoef[s][3]++
			}
		case 8:
			if st.mmCoef[s][3] > -0x20 {
				st.mmCoef[s][4]--
			}
		case 9:
			if st.mmCoef[s][3] < 0x20 {
				st.mmCoef[s][4]++
			}
		}
		if (st.mmCounter[s] & 0xFF) == 0 {
			st.mmCost5c[s] -= st.mmCost64[s]
			st.mmCost64[s] = st.mmCost5c[s]
			st.mmCost60[s] -= st.mmCost68[s]
			st.mmCost68[s] = st.mmCost60[s]
		}
	}
	if st.escapeSelector == 9 {
		st.mmGlobal, st.mmGlobal2 = st.mmGlobal2, st.mmGlobal
	}
	st.slotHash[s] = (st.slotHash[s] << 8) + uint32(deltaByte)
	if st.escapeSelector == 7 {
		st.slotHash74[s] = (st.slotHash74[s] << 8) + uint32(alzS7BankC[deltaByte])
		st.slotHash78[s] = (st.slotHash78[s] << 8) + uint32(alzS7BankD[deltaByte])
	}
}

func (d *alzDec) mmScore(s int) {
	st := &d.st
	h1Old := st.mmHist[s][1]
	h2Old := st.mmHist[s][2]
	newH1 := st.mmDelta[s] - st.mmHist[s][0]
	score := st.mmLast[s]*16 +
		st.mmCoef[s][0]*st.mmDelta[s] +
		st.mmCoef[s][1]*newH1 +
		st.mmCoef[s][2]*h1Old +
		st.mmCoef[s][3]*h2Old +
		st.mmCoef[s][4]*st.mmGlobal
	st.mmHist[s][3] = h2Old
	st.mmHist[s][2] = h1Old
	st.mmHist[s][1] = newH1
	st.mmHist[s][0] = st.mmDelta[s]
	score /= 16
	st.mmPrevScore = score
	if st.mmCost5c[s] > st.mmCost60[s] {
		st.sideBias = byte(st.mmLast[s])
	} else {
		st.sideBias = byte(score)
	}
}

func (d *alzDec) mmSlotUpdate6(outByte, deltaByte byte) {
	st := &d.st
	gcnt := int32(st.outputPos) - 1
	outS := alzSext8(outByte)
	ringDelta := outS - st.candCur
	baseVal := alzSext8(byte(st.candScore[3]-outS)) * 16

	st.mmAcc[0][0] += alzMMW(baseVal)
	st.mmAcc[0][1] += alzMMW(baseVal - st.mmHist[0][0])
	st.mmAcc[0][2] += alzMMW(baseVal + st.mmHist[0][0])
	st.mmAcc[0][3] += alzMMW(baseVal - st.mmHist[0][1])
	st.mmAcc[0][4] += alzMMW(baseVal + st.mmHist[0][1])
	st.mmAcc[0][5] += alzMMW(baseVal - st.mmHist[0][2])
	st.mmAcc[0][6] += alzMMW(baseVal + st.mmHist[0][2])
	st.mmAcc[0][7] += alzMMW(baseVal - st.mmHist[0][3])
	st.mmAcc[0][8] += alzMMW(baseVal + st.mmHist[0][3])
	st.mmAcc[0][9] += alzMMW(baseVal - st.mmHist[0][4])
	st.mmAcc[0][10] += alzMMW(baseVal + st.mmHist[0][4])

	st.mmCounter[0]++
	st.mmDelta[0] = alzSext8(byte(outS - st.mmLast[0]))
	st.mmLast[0] = outS

	if (st.mmCounter[0] & 0xF) == 0 {
		minV := st.mmAcc[0][0]
		k := 0
		st.mmAcc[0][0] = 0
		for i := 1; i <= 10; i++ {
			v := st.mmAcc[0][i]
			if minV > v {
				minV = v
				k = i
			}
			st.mmAcc[0][i] = 0
		}
		switch k - 1 {
		case 0:
			if st.mmCoef[0][0] > -0x20 {
				st.mmCoef[0][0]--
			}
		case 1:
			if st.mmCoef[0][0] < 0x20 {
				st.mmCoef[0][0]++
			}
		case 2:
			if st.mmCoef[0][1] > -0x20 {
				st.mmCoef[0][1]--
			}
		case 3:
			if st.mmCoef[0][1] < 0x20 {
				st.mmCoef[0][1]++
			}
		case 4:
			if st.mmCoef[0][2] > -0x20 {
				st.mmCoef[0][2]--
			}
		case 5:
			if st.mmCoef[0][2] < 0x20 {
				st.mmCoef[0][2]++
			}
		case 6:
			if st.mmCoef[0][3] > -0x20 {
				st.mmCoef[0][3]--
			}
		case 7:
			if st.mmCoef[0][3] < 0x20 {
				st.mmCoef[0][3]++
			}
		case 8:
			if st.mmCoef[0][3] > -0x20 {
				st.mmCoef[0][4]--
			}
		case 9:
			if st.mmCoef[0][3] < 0x20 {
				st.mmCoef[0][4]++
			}
		}
	}

	st.deltaRing[gcnt&0x7F] = ringDelta
	if (alzCandMask[st.candBest0] & gcnt) == 0 {
		st.candBest1 = 2
		st.candBest2 = 2
		ediMin := int32(0xFFFF)
		for a := int32(2); a <= 123; a++ {
			d1 := (st.deltaRing[(gcnt-1)&0x7F] - st.deltaRing[(gcnt-1-a)&0x7F]) & 0xFFF
			d2 := (st.deltaRing[gcnt&0x7F] - st.deltaRing[(gcnt-a)&0x7F]) & 0xFFF
			d3 := (st.deltaRing[(gcnt-2)&0x7F] - st.deltaRing[(gcnt-2-a)&0x7F]) & 0xFFF
			sum := alzMMW(d1) + alzMMW(d2) + alzMMW(d3)
			st.candAcc[a] = ((st.candAcc[a] * 13) >> 4) + sum
			if st.candAcc[a] < st.candAcc[st.candBest1] {
				st.candBest1 = a
			}
			if sum < ediMin {
				ediMin = sum
				st.candBest2 = a
			}
		}
	}
	res := [6]int32{
		outS - st.candScore[0],
		outS - st.candScore[1],
		outS - st.candScore[2],
		outS - st.candScore[3],
		ringDelta - st.candScore[4],
		ringDelta - st.candScore[5],
	}
	st.candBest0 = 0
	ringPos := int(gcnt & 0xFF)
	for k := 0; k <= 5; k++ {
		st.resBank[k][256] -= st.resBank[k][ringPos]
		bv := alzCandBucket9[res[k]&0x1FF]
		st.resBank[k][ringPos] = bv
		st.resBank[k][256] += bv
		if st.resBank[k][256] < st.resBank[st.candBest0][256] {
			st.candBest0 = int32(k)
		}
	}
	st.candPrev = st.candCur
	st.candCur = outS
	st.slotHash[0] = (st.slotHash[0] << 8) + uint32(deltaByte)
	st.slotHash74[0] = (st.slotHash74[0] << 8) + uint32(alzCandByteA(deltaByte))
	st.slotHash78[0] = (st.slotHash78[0] << 8) + uint32(alzCandByteB(deltaByte))
}

func (d *alzDec) mmScore6(sel byte) {
	st := &d.st
	st.candScore[0] = 0
	st.candScore[1] = st.candCur
	st.candScore[2] = (st.candCur + st.candCur) - st.candPrev
	ringV := st.deltaRing[(int32(st.outputPos)-st.candBest1)&0x7F]
	oldH1 := st.mmHist[0][1]
	oldH2 := st.mmHist[0][2]
	newH1 := st.mmDelta[0] - st.mmHist[0][0]
	st.mmHist[0][4] = ringV
	st.mmHist[0][3] = oldH2
	st.mmHist[0][2] = oldH1
	st.mmHist[0][1] = newH1
	st.mmHist[0][0] = st.mmDelta[0]
	score := (st.mmLast[0]*16 +
		st.mmCoef[0][0]*st.mmDelta[0] +
		st.mmCoef[0][1]*newH1 +
		st.mmCoef[0][2]*oldH1 +
		st.mmCoef[0][3]*oldH2 +
		st.mmCoef[0][4]*ringV) / 16
	st.candScore[3] = score
	st.candScore[4] = ringV
	st.candScore[5] = st.deltaRing[(int32(st.outputPos)-st.candBest2)&0x7F]
	sb := byte(st.candScore[st.candBest0])
	if st.candBest0 >= 4 {
		sb += byte(st.candCur)
	}
	st.sideBias = sb
	base := uint32(0x3E5)
	if sel == 5 {
		st.sideBias += 0x80
		base = 0x3E1
	}
	if st.slotHash[0] == 0 {
		base++
	} else if st.slotHash74[0] == 0 {
		base += 2
	} else if st.slotHash78[0] == 0 {
		base += 3
	}
	st.sideSecondary = base
}

func (d *alzDec) sidePostUpdate(outputByte byte) {
	st := &d.st
	delta := outputByte - st.sideBias
	if st.sideDir != 0 {
		delta = byte(-int(delta))
	}
	if delta >= 0x80 {
		if st.sideDir != 0 {
			st.sideDir = 0
		} else {
			st.sideDir = 1
		}
	}

	if st.escapeSelector >= 1 && st.escapeSelector <= 4 && st.escapeSelector != 3 {
		switch st.escapeSelector {
		case 1:
			st.sideSecondary = uint32(0x301 +
				(int(alzSelTab16[int(st.sideSecondary-0x301)&0xF]) << 4) +
				int(alzSelTab2[delta]))
		case 2:
			st.sideSecondary = uint32(0x321 + (int(st.sideModCount) << 4) + int(alzSelTab2[delta]))
		case 4:
			st.sideSecondary = uint32(0x3A1 + (int(st.sideModCount) << 4) + int(alzSelTab2[delta]))
		}
		if st.sidePrimary != 0 {
			st.sideModCount = st.outputPos % st.sidePrimary
		} else {
			st.sideModCount = 0
		}
		st.sideBias = byte(st.rollingHistory >> st.escapeLiteralBias)
		st.mmOutCount++
		return
	}

	if st.escapeSelector == 5 || st.escapeSelector == 6 {
		if st.escapeSelector == 5 {
			d.mmSlotUpdate6(outputByte^0x80, delta)
		} else {
			d.mmSlotUpdate6(outputByte, delta)
		}
		st.mmOutCount++
		if st.sidePrimary != 0 {
			st.sideModCount = st.outputPos % st.sidePrimary
		} else {
			st.sideModCount = 0
		}
		st.sideBias = byte(st.rollingHistory >> st.escapeLiteralBias)
		d.mmScore6(st.escapeSelector)
		return
	}

	if st.escapeSelector == 7 {
		oldEdi := int(st.sideModCount) & 0xF
		d.mmSlotUpdate(oldEdi, outputByte^0x80, delta)
		st.mmOutCount++
		newEdi := 0
		if st.sidePrimary != 0 {
			newEdi = int(st.outputPos % st.sidePrimary)
		}
		st.sideModCount = uint32(newEdi)
		d.mmScore(newEdi)
		st.sideBias += 0x80
		base7 := uint32(0x3E9 + newEdi)
		if st.slotHash[newEdi&0xF] == 0 {
			base7 += 2
		} else if st.slotHash74[newEdi&0xF] == 0 {
			base7 += 4
		} else if st.slotHash78[newEdi&0xF] == 0 {
			base7 += 6
		}
		st.sideSecondary = base7
		st.sideDir = st.slotDir[newEdi&0xF]
		return
	}

	if st.escapeSelector == 3 {
		oldSmc := int(st.sideModCount)
		var baseIdx byte
		if st.s3Active != 0 {
			refB := byte(st.rollingHistory >> 24)
			idxB := outputByte - refB
			st.sideDir = st.s3DirSaved
			if st.sideDir != 0 {
				idxB = byte(-int(idxB))
			}
			if idxB >= 0x80 {
				if st.sideDir != 0 {
					st.sideDir = 0
				} else {
					st.sideDir = 1
				}
			}
			baseIdx = idxB
		} else {
			baseIdx = delta
		}
		if outputByte == st.s3PredTab[st.s3Idx] {
			st.s3Counter[st.s3Idx]++
		} else {
			st.s3Counter[st.s3Idx] >>= 1
		}
		st.sideSecondary = uint32(0x341 + (oldSmc << 5) + int(alzS3Tab[baseIdx]))
		st.mmOutCount++
		if st.sidePrimary != 0 {
			st.sideModCount = st.outputPos % st.sidePrimary
		} else {
			st.sideModCount = 0
		}
		st.sideBias = byte(st.rollingHistory >> st.escapeLiteralBias)
		statIdx := int(st.outputPos % 6)
		st.s3Idx = byte(statIdx)
		confident := st.s3Counter[statIdx] > 8
		pred := byte(int(st.sideBias) + int(st.rollingHistory&0xFF) - int((st.rollingHistory>>24)&0xFF))
		st.s3PredTab[statIdx] = pred
		active := confident && st.s3Streak < 5
		if active {
			st.s3Active = 1
			st.s3DirSaved = st.sideDir
			st.sideSecondary = uint32(0x351 + (oldSmc << 5))
			st.sideBias = st.s3PredTab[statIdx]
			st.sideDir = 0
		} else {
			st.s3Active = 0
		}
		if confident {
			st.s3Streak++
		} else {
			st.s3Streak = 0
		}
		return
	}

	if st.escapeSelector < 8 {
		d.rc.corrupt = true
		return
	}

	oldEdi := int(st.sideModCount) & 0xF
	d.mmSlotUpdate(oldEdi, outputByte, delta)
	st.mmOutCount++
	newEdi := 0
	if st.sidePrimary != 0 {
		newEdi = int(st.outputPos % st.sidePrimary)
	}
	st.sideModCount = uint32(newEdi)
	d.mmScore(newEdi)
	if st.escapeSelector == 8 {
		if st.slotHash[newEdi&0xF] != 0 {
			st.sideSecondary = alzSelectorSecondaryBase[8] + uint32(newEdi)
		} else {
			st.sideSecondary = alzSelectorSecondaryBase[8] + 2
		}
	} else {
		if st.slotHash[newEdi&0xF] != 0 {
			st.sideSecondary = alzSelectorSecondaryBase[st.escapeSelector] + uint32(newEdi)
		} else {
			st.sideSecondary = alzSelectorSecondaryBase[st.escapeSelector] + 4
		}
	}
	st.sideDir = st.slotDir[newEdi&0xF]
}

func (d *alzDec) applyEscape(selector int) {
	if selector < 0 {
		selector = 0
	} else if selector > 10 {
		selector = 10
	}
	if selector == int(d.st.escapeSelector) {
		d.st.escapeChanged = false
		return
	}
	d.st.escapeChanged = selector == 10
	if selector == 10 {
		for i := 0x200; i <= 0x2FF; i++ {
			d.bmRescaleEntry(i)
		}
		selector = 0
	}
	d.st.escapeSelector = byte(selector)
	d.st.sidePrimary = alzSelectorPrimaryKind[selector]
	d.st.sideSecondary = alzSelectorSecondaryBase[selector]
	d.st.escapeLiteralBias = alzSelectorLiteralBias[selector]
	d.st.sideDir = 0
	d.st.sideBias = 0
	d.st.sideModCount = 0

	if selector >= 5 {
		d.st.mmHist = [10][5]int32{}
		d.st.mmCoef = [10][5]int32{}
		d.st.mmLast = [10]int32{}
		d.st.mmDelta = [10]int32{}
		d.st.mmAcc = [10][11]int32{}
		d.st.mmCost5c = [10]int32{}
		d.st.mmCost60 = [10]int32{}
		d.st.mmCost64 = [10]int32{}
		d.st.mmCost68 = [10]int32{}
		d.st.mmCounter = [10]uint32{}
		d.st.mmGlobal = 0
		d.st.mmGlobal2 = 0
		d.st.mmPrevScore = 0
		d.st.candAcc = [124]int32{}
		d.st.deltaRing = [128]int32{}
		d.st.candScore = [6]int32{}
		d.st.resBank = [6][257]int32{}
		d.st.candCur = 0
		d.st.candPrev = 0
		d.st.candBest0 = 0
		d.st.candBest1 = 0
		d.st.candBest2 = 2
		for i := 0; i < 16; i++ {
			d.st.slotDir[i] = 0
			if i <= 3 {
				d.st.slotHash[i] = 0xFFFFFFFF
				d.st.slotHash74[i] = 0xFFFFFFFF
				d.st.slotHash78[i] = 0xFFFFFFFF
			} else {
				d.st.slotHash[i] = 0
				d.st.slotHash74[i] = 0
				d.st.slotHash78[i] = 0
			}
		}
	}
	if selector == 5 || selector == 6 {
		d.st.escapeModelFlag = 1
	} else {
		d.st.escapeModelFlag = 0
	}
}

func (d *alzDec) handleEscape() {
	sel := int(d.rc.uniform(11))
	if d.rc.corrupt {
		return
	}
	d.applyEscape(sel)
}

func (d *alzDec) decodeTokenClass() int {
	probed := false
	histKey := uint16(d.st.rollingHistory & 0xFFFF)
	var classIdx int
	if d.st.repeatRun != 0 {
		if d.st.repeatRun > 2 {
			classIdx = 65
		} else {
			classIdx = 64
		}
	} else {
		classIdx = int(d.st.literalMode)
		if classIdx <= 15 {
			probed = true
			hb := d.tokenHistory[histKey]
			if (hb & 0x38) != 0 {
				classIdx = 32 + int(hb>>3)
			}
		}
		if classIdx > 63 {
			classIdx = 63
		}
	}

	total := uint32(d.tokenClass[classIdx][5])
	if total == 0 {
		d.rc.corrupt = true
		return 0
	}
	th := d.rc.threshold(total)
	result := 4
	for i := 4; i >= 0; i-- {
		if th >= uint32(d.tokenClass[classIdx][i]) {
			result = i
			break
		}
	}
	lo := uint32(d.tokenClass[classIdx][result])
	var hi uint32
	if result == 4 {
		hi = uint32(d.tokenClass[classIdx][5])
	} else {
		hi = uint32(d.tokenClass[classIdx][result+1])
	}
	d.rc.remove(lo, hi)

	if result != 0 {
		for i := result + 1; i <= 4; i++ {
			d.tokenClass[classIdx][i] += 88
		}
		d.tokenClass[classIdx][5] += 88
		d.st.rangeModelEpoch++
		if d.tokenClass[classIdx][5] >= 16384 {
			var freq [5]uint32
			for i := 1; i <= 4; i++ {
				freq[i] = (uint32(d.tokenClass[classIdx][i+1]-d.tokenClass[classIdx][i]) + 1) >> 1
			}
			for i := 1; i <= 4; i++ {
				d.tokenClass[classIdx][i+1] = uint16(uint32(d.tokenClass[classIdx][i]) + freq[i])
			}
		}
		if probed {
			cm1 := byte((result - 1) & 3)
			stored := d.tokenHistory[histKey]
			if (stored >> 6) == cm1 {
				if (stored & 63) != 63 {
					stored++
				}
			} else {
				stored = cm1 << 6
			}
			d.tokenHistory[histKey] = stored
		}
		idx := ((result - 1) << 5) + int(d.st.literalMode&31)
		if idx < 0 || idx > 159 {
			d.rc.corrupt = true
		} else {
			d.st.literalMode = alzLiteralModeNext[idx]
		}
	}
	return result
}

func (d *alzDec) mDistSlot(prob []uint16, trans []byte, initState, fallback int) int {
	state := initState
	slot := fallback
	for state != 0 {
		if d.rc.bit12Shift(&prob[state], 6) == 0 {
			slot = state
		}
		branch := 0
		if slot > state {
			branch = 1
		}
		state = int(trans[2*state+branch])
	}
	return slot
}

func (d *alzDec) mClass1Dist() uint32 {
	slot := d.mDistSlot(d.mSlotLong[:], alzFullDistanceNext[:], 0x10, 0x2C)
	k := slot - 1
	if k < 0 || k >= 44 {
		d.rc.corrupt = true
		return 1
	}
	base := alzDistanceBase[k]
	if k == 0 {
		return base
	}
	span := alzDistanceSpan[k]
	limit := d.st.outputPos
	if base+span-1 > limit {
		if limit < base {
			d.rc.corrupt = true
			return 1
		}
		span = limit - base + 1
	}
	lowBit := -1
	var extra uint32
	if span >= 4 {
		lowBit = d.rc.bit12Shift(&d.mLowBit, 6)
		span >>= 1
	}
	if span > 0x800 {
		nblocks := ((span - 1) >> 11) + 1
		v := d.rc.uniform(nblocks)
		extra += v << 11
		if nblocks != v+1 {
			span = 0x800
		} else {
			span -= v << 11
		}
	}
	if span >= 2 {
		extra += d.rc.uniform(span)
	}
	if lowBit != -1 {
		extra = extra*2 + uint32(lowBit)
	}
	return base + extra
}

func (d *alzDec) mLengthDecode(cls int, dist uint32) uint32 {
	ediState := 2
	predByte := 0
	sec := 0
	var predPtr uint32
	hasPred := false
	var eax int
	if cls == 1 {
		var m int
		switch {
		case dist < 0x100:
			m = 0
		case dist < 0x1000:
			m = 1
		case dist < 0x10000:
			m = 2
		case dist < 0x100000:
			m = 3
		default:
			m = 4
		}
		ediState = m + 3
		eax = m
	} else {
		eax = 5
		if d.st.repeatRun != 0 {
			if d.st.repeatRun > 2 {
				eax = 7
			} else {
				eax = 6
			}
		}
	}
	if eax <= 5 && dist > 1 {
		b0 := uint32(d.window[(d.st.windowPos-dist)&d.dictMask])
		b1 := uint32(d.window[(d.st.windowPos-dist+1)&d.dictMask])
		ctx := (b0 << 8) | b1
		if eax == 5 {
			ctx += 0x10000
		}
		predPtr = ctx
		hasPred = true
		predByte = int(d.mLenPred[predPtr])
		sec = int(d.mLenPred[predPtr+0x20000])
		d.mLenPred[predPtr+0x20000] = byte(predByte)
	}
	esi := 10
	last := esi + 1
	for {
		last = esi + 1
		if ediState < esi+1 {
			addr := uint32(eax) * 1024
			if esi >= predByte {
				addr += 256
			}
			if sec <= esi {
				addr += 512
			}
			addr += uint32(esi)
			if d.rc.bit12Shift(&d.mLength[addr], 5) == 0 {
				last = esi
			}
		}
		b := 0
		if esi < last {
			b = 1
		}
		esi = int(alzLengthNext[2*esi+b])
		if esi == 0 {
			break
		}
	}
	if hasPred {
		d.mLenPred[predPtr] = byte(last & 0xFF)
	}
	return uint32(last & 0xFF)
}

func (d *alzDec) decodeMatch(token int) (uint32, uint32, bool) {
	var dist uint32
	var slotMark int
	if token == 1 {
		dist = d.mClass1Dist()
		slotMark = 0xFF
	} else if token == 2 {
		dist = d.st.recentDistance[0]
		slotMark = 0
	} else {
		slot := d.mDistSlot(d.mSlotShort[:], alzShortDistanceNext[:], 1, 0xB)
		if slot < 0 || slot >= alzMaxRecent {
			d.rc.corrupt = true
			return 0, 0, false
		}
		dist = d.st.recentDistance[slot]
		slotMark = slot
	}
	count := d.mLengthDecode(token, dist)
	if dist > 1 || d.st.repeatRun > 1 {
		if slotMark != 0 {
			idx := slotMark
			if slotMark == 0xFF {
				idx = 11
			}
			for i := idx; i >= 1; i-- {
				d.st.recentDistance[i] = d.st.recentDistance[i-1]
			}
			d.st.recentDistance[0] = dist
		}
	}
	return dist, count, !d.rc.corrupt
}

func (d *alzDec) resetModels() {
	for i := 0; i < 66; i++ {
		if i < 64 {
			d.tokenClass[i] = alzTokenSeedNormal
		} else {
			d.tokenClass[i] = alzTokenSeedRepeat
		}
	}
	for c := 0; c < alzBMNCtx; c++ {
		d.bmEW[c] = 1
		d.bmCounter[c] = 16384
	}
	for c := 0x301; c <= 0x3F8; c++ {
		d.bmCounter[c] = 256
	}
	for c := 0x3F9; c <= 0x400; c++ {
		for s := 0; s < 256; s++ {
			d.bmFreq[c][s] = 2
		}
		d.bmRebuildFenwick(c)
		d.bmEW[c] = 0
	}
	for c := 0x401; c < alzBMNCtx; c++ {
		for s := 0; s < 256; s++ {
			d.bmFreq[c][s] = 4
		}
		d.bmRebuildFenwick(c)
		d.bmEW[c] = 0
	}
	d.bmAcc80 = 0x91ADC0
	for c := 0; c < 256; c++ {
		d.bmTable[c] = 37440
	}
	d.bmPCounter = 255

	for i := 0; i < 64; i++ {
		d.mSlotShort[i] = alzInitProb
		d.mSlotLong[i] = alzInitProb
	}
	d.mLowBit = alzInitProb
	for i := 0; i < 8192; i++ {
		d.mLength[i] = alzInitProb
	}
}

func (d *alzDec) rebuildBlockModel() {
	for c := 0; c <= 0x300; c++ {
		d.bmTree[c] = [256]uint16{}
		d.bmFreq[c] = [256]uint16{}
		d.bmEW[c] = 1
		d.bmCounter[c] = 0x4000
	}
	for c := 0; c < 66; c++ {
		prev := uint32(d.tokenClass[c][1])
		acc := prev
		for s := 2; s <= 5; s++ {
			cur := uint32(d.tokenClass[c][s])
			acc += (cur - prev + 1) >> 1
			d.tokenClass[c][s] = uint16(acc)
			prev = cur
		}
	}
	for c := 0x301; c <= 0x3F8; c++ {
		d.bmRescaleEntry(c)
	}
	for c := 0x3F9; c <= 0x40B; c++ {
		d.bmRescaleCtx2(c)
	}
	for c := 0; c < 256; c++ {
		d.bmTable[c] = 0x9240
	}
	d.bmPCounter = 255
	d.bmAcc80 = 0x91ADC0
	d.bmAcc8c = 0
	d.bmAcc90 = 0
	d.handleEscape()
}

func (d *alzDec) decodeItem() bool {
	escCount := 0
	var token int
	for {
		token = d.decodeTokenClass()
		if d.rc.corrupt {
			return false
		}
		if token != 0 {
			break
		}
		d.handleEscape()
		escCount++
		if escCount > 64 || d.rc.corrupt {
			d.rc.corrupt = true
			return false
		}
	}

	if token == 4 {
		var b byte
		if d.st.escapeSelector != 0 {
			b = d.sideDecodeLiteral()
		} else {
			b = d.decodeLiteral()
		}
		d.bmFlag = 0
		if d.rc.corrupt || int(d.st.outputPos) >= len(d.out) {
			d.rc.corrupt = true
			return false
		}
		d.putByte(b)
		if d.st.escapeSelector != 0 {
			d.sidePostUpdate(b)
			if d.rc.corrupt {
				return false
			}
		}
		d.st.repeatRun = 0
		return true
	}

	dist, count, ok := d.decodeMatch(token)
	if !ok {
		return false
	}
	if uint64(count) > uint64(len(d.out))-uint64(d.st.outputPos) {
		d.rc.corrupt = true
		return false
	}
	winBefore := d.st.windowPos
	d.copyMatch(dist, count)
	if count != 255 {
		d.st.matchFlagByte = 1
		d.st.lastMatchTail = d.srcAfterMatch(dist, count, winBefore)
	} else {
		d.st.matchFlagByte = 0
	}
	d.bmFlag = d.st.matchFlagByte
	if d.st.matchFlagByte != 0 {
		d.bmPredB = d.st.lastMatchTail
	}
	if count == 255 {
		d.st.repeatRun++
	} else {
		d.st.repeatRun = 0
	}
	return true
}

func uhaALZDecode(src []byte, order int, usize uint32, memberEnds []uint32, out []byte) error {
	if order < uhaOrderALZMin || order > uhaOrderALZMax {
		return errors.New("uha: invalid ALZ order")
	}
	if uint32(len(out)) < usize {
		return errors.New("uha: ALZ output buffer too small")
	}
	if usize == 0 {
		return nil
	}
	alzInitTables()

	dictSize := uint32(1) << uint(((order-40)%16)+10)
	if dictSize < 1024 {
		dictSize = 1024
	}
	d := &alzDec{
		dictSize: dictSize,
		dictMask: dictSize - 1,
		window:   make([]byte, dictSize+4096),
		out:      out,
	}
	d.st.sidePrimary = 1
	for i := 0; i < 16; i++ {
		d.st.slotHash[i] = 0xFFFFFFFF
	}
	d.resetModels()
	d.rc.init(src)
	d.handleEscape()

	member := 0
	nextBoundary := uint32(0)
	advance := func() {
		target := usize
		if usize-nextBoundary > 0x20000 {
			target = nextBoundary + 0x20000
		}
		for member < len(memberEnds) && memberEnds[member] < target {
			member++
		}
		if member < len(memberEnds) {
			nextBoundary = memberEnds[member]
		} else {
			nextBoundary = usize
		}
	}
	advance()

	for d.st.outputPos < usize {
		if d.st.outputPos >= nextBoundary {
			d.rebuildBlockModel()
			advance()
			if d.rc.corrupt {
				break
			}
		}
		if !d.decodeItem() || d.rc.corrupt {
			break
		}
	}
	if d.rc.corrupt || d.st.outputPos != usize {
		return errors.New("uha: corrupt ALZ stream")
	}
	return nil
}
