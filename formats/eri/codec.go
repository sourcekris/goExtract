package eri

import (
	"encoding/binary"
	"fmt"
	"math"
	"math/bits"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
)

// initTab holds the initial frequency weights for ERI 5.1's binary-interpolative
// range coder (extracted from eri_patched.bin @ 0x20720).
var initTab = [32]uint32{
	0x00000008, 0x00001800, 0x00000100, 0x00000040,
	0x00000020, 0x00000018, 0x00000010, 0x00000010,
	0x00000010, 0x00000010, 0x00000010, 0x00000010,
	0x00000010, 0x00000010, 0x00000010, 0x00000010,
	0x00000010, 0x00000010, 0x00000010, 0x00000010,
	0x00000010, 0x00000010, 0x00000010, 0x00000010,
	0x00000010, 0x00000010, 0x00000010, 0x00000010,
	0x00000010, 0x00000010, 0x00000010, 0x20000000,
}

type rcNode struct {
	left   *rcNode
	right  *rcNode
	c0     uint32
	cTotal uint32
}

type rangeDec struct {
	src   []byte
	pos   int
	code  uint64
	rng   uint32
	roots [32][32]*rcNode
}

func newRangeDec(src []byte, start int) *rangeDec {
	d := &rangeDec{src: src, pos: start, rng: 0xFFFFFFFF}
	for i := 0; i < 8; i++ {
		var b byte
		if d.pos < len(d.src) {
			b = d.src[d.pos]
			d.pos++
		}
		d.code = (d.code << 8) | uint64(b)
	}
	return d
}

func (d *rangeDec) decodeInt(dl uint32, maxVal uint32) (uint32, error) {
	if dl >= 7 {
		dl = 7
	}
	ebp := maxVal
	useFixed := false
	if maxVal == 1 {
		useFixed = true
	} else if dl < 1 {
		ebp = maxVal + 2
		if maxVal < 14 {
			dl = 31
		}
	}

	rootIdx := 0
	if ebp > 0 {
		rootIdx = (bits.Len32(ebp) - 1) >> 1
	}
	if rootIdx >= 32 {
		return 0, fmt.Errorf("eri: range coder root index out of bounds (%d)", rootIdx)
	}

	span := maxVal + 1
	var flag uint32
	var val uint32
	half := span >> 1

	nodePtr := &d.roots[dl][rootIdx]
	for half > 0 {
		node := *nodePtr
		if node == nil {
			c0 := initTab[dl]
			node = &rcNode{c0: c0, cTotal: c0 * 2}
			*nodePtr = node
		}

		var p uint32
		if useFixed {
			p = 0x80000000
		} else {
			// Matches x87 FPU round-to-nearest-even:
			// round((uint64(half)<<32 * c0) / (span * cTotal)) << 1
			num := float64(uint64(half)<<32) * float64(node.c0)
			den := float64(span) * float64(node.cTotal)
			if den == 0 {
				return 0, fmt.Errorf("eri: range coder zero denominator")
			}
			q := uint32(int32(math.RoundToEven(num / den)))
			p = q << 1
		}
		node.cTotal++

		if d.rng == 0 {
			return 0, fmt.Errorf("eri: range coder zero range")
		}
		qCode := uint32(d.code / uint64(d.rng))
		var newRng, lowFrac uint32
		if qCode < p {
			node.c0++
			span = half
			prod := uint64(p) * uint64(d.rng)
			lowFrac = uint32(prod)
			newRng = uint32(prod >> 32)
			nodePtr = &node.left
		} else {
			if (flag & 0xFF) < 0xFF {
				flag = 0xC28BD000
				nodePtr = &node.left
			} else {
				val += half
				nodePtr = &node.right
			}
			span -= half
			prod := uint64(p) * uint64(d.rng)
			d.code -= prod
			lo := uint32(prod)
			hi := uint32(prod >> 32)
			lowFrac = -lo
			var borrow uint32
			if lo != 0 {
				borrow = 1
			}
			newRng = d.rng - hi - borrow
		}

		if newRng == 0 && lowFrac == 0 {
			return 0, fmt.Errorf("eri: range coder underflow")
		}
		for newRng < 0x01000000 {
			lowFrac = bits.RotateLeft32(lowFrac, 8)
			newRng = (newRng << 8) | (lowFrac & 0xFF)
			var b byte
			if d.pos < len(d.src) {
				b = d.src[d.pos]
				d.pos++
			}
			d.code = (d.code << 8) | uint64(b)
		}
		d.rng = newRng
		flag = (flag &^ 0xFF) | 0xFF
		half = span >> 1
	}

	if ((flag >> 8) & 0xFF) != 0 {
		val = maxVal - val
	}
	return val, nil
}

func (d *rangeDec) decodeArray(arr []uint32, lo, hi int, total uint32) error {
	if total == 0 {
		for i := lo; i < hi; i++ {
			arr[i] = 0
		}
		return nil
	}
	if hi-lo <= 0 {
		return fmt.Errorf("eri: empty range array slice [%d:%d]", lo, hi)
	}
	if hi-lo == 1 {
		arr[lo] = total
		return nil
	}
	dl := uint32(bits.Len32(uint32(hi-1-lo)) - 1)
	mid := lo + (1 << dl)
	leftSum, err := d.decodeInt(dl, total)
	if err != nil {
		return err
	}
	if leftSum > total {
		return fmt.Errorf("eri: decoded split sum %d exceeds total %d", leftSum, total)
	}
	if err := d.decodeArray(arr, lo, mid, leftSum); err != nil {
		return err
	}
	return d.decodeArray(arr, mid, hi, total-leftSum)
}

// decodeStage1Block decodes one ERI 5.1 Stage-1 block:
// 9 uint32 header (blockLen + ones[1..8]) -> range-coded bit-runs ->
// 8-level binary wavelet tree -> blockLen bytes.
func decodeStage1Block(payload []byte, maxBlockLen uint32) ([]byte, int, error) {
	if len(payload) < 36 {
		return nil, 0, fmt.Errorf("eri: truncated stage1 header (%d bytes)", len(payload))
	}
	blockLen := binary.LittleEndian.Uint32(payload[0:4])
	if blockLen == 0 || blockLen > maxBlockLen {
		return nil, 0, fmt.Errorf("eri: invalid stage1 block length %d (max %d)", blockLen, maxBlockLen)
	}
	var ones [9]uint32
	for k := 1; k <= 8; k++ {
		ones[k] = binary.LittleEndian.Uint32(payload[k*4 : k*4+4])
		if ones[k] > blockLen {
			return nil, 0, fmt.Errorf("eri: invalid stage1 bit count ones[%d]=%d > blockLen=%d", k, ones[k], blockLen)
		}
	}

	if _, err := archiveutil.CheckOutputSize(int64(blockLen), archiveutil.DefaultMaxMemberBytes+65536); err != nil {
		return nil, 0, fmt.Errorf("eri: %w", err)
	}

	rd := newRangeDec(payload, 36)

	// Each of the 8 wavelet levels emits exactly blockLen bits -> 8*blockLen bits total.
	expectedWords := int((uint64(blockLen)*8 + 31) / 32)
	initWords := expectedWords + 2
	if initWords > 1<<20 {
		initWords = 1 << 20
	}
	bitsOut := make([]uint32, 0, initWords)
	var curWord uint32 = 0xFFFFFFFF
	var bitMask uint32 = 1

	emitBit0 := func() {
		curWord >>= 1
		bitMask = bits.RotateLeft32(bitMask, 1)
		if bitMask == 1 {
			bitsOut = append(bitsOut, curWord)
			curWord = 0xFFFFFFFF
		}
	}
	emitBit1 := func() {
		curWord = bits.RotateLeft32(curWord, -1)
		bitMask = bits.RotateLeft32(bitMask, 1)
		if bitMask == 1 {
			bitsOut = append(bitsOut, curWord)
			curWord = 0xFFFFFFFF
		}
	}

	for k := 1; k <= 8; k++ {
		cnt := int(blockLen + 1 - ones[k])
		arr := make([]uint32, cnt+2)
		if err := rd.decodeArray(arr, 0, cnt, ones[k]); err != nil {
			return nil, 0, err
		}
		arr[cnt] = 0xFFFFFFFF
		half := ((cnt + 1) &^ 1) >> 1
		levelBits := uint64(0)
		for i := 0; i < half; i++ {
			n0 := arr[i]
			runs0 := uint64(n0)
			if i > 0 {
				runs0++
			}
			levelBits += runs0
			if levelBits > uint64(blockLen) {
				return nil, 0, fmt.Errorf("eri: wavelet level %d bit overflow", k)
			}
			for j := uint64(0); j < runs0; j++ {
				emitBit0()
			}
			n1 := arr[i+half]
			if n1 == 0xFFFFFFFF {
				break
			}
			runs1 := uint64(n1) + 1
			levelBits += runs1
			if levelBits > uint64(blockLen) {
				return nil, 0, fmt.Errorf("eri: wavelet level %d bit overflow", k)
			}
			for j := uint64(0); j < runs1; j++ {
				emitBit1()
			}
		}
	}

	// Flush final partial word.
	bsr := bits.Len32(bitMask) - 1
	remShift := uint(bsr^31) + 1
	curWord >>= remShift
	bitsOut = append(bitsOut, curWord)

	if len(bitsOut) == 0 {
		return nil, 0, fmt.Errorf("eri: empty wavelet bitstream")
	}

	// Walk the upper 127 internal nodes of the 255-node binary wavelet tree to
	// derive exact child counts from the concatenated level bitstreams.
	var nodeCounts [256]uint32
	nodeCounts[254] = blockLen
	rdIdx := 0
	rdWord := bitsOut[0]
	rdMask := uint32(1)
	esiIdx := 254
	ediIdx := 254
	for {
		n := nodeCounts[ediIdx]
		var onesCnt uint32
		for j := uint32(0); j < n; j++ {
			onesCnt += rdWord & 1
			rdWord >>= 1
			rdMask = bits.RotateLeft32(rdMask, 1)
			if rdMask == 1 {
				rdIdx++
				if rdIdx < len(bitsOut) {
					rdWord = bitsOut[rdIdx]
				} else {
					rdWord = 0
				}
			}
		}
		esiIdx -= 2
		nodeCounts[esiIdx+1] = onesCnt
		nodeCounts[esiIdx] = n - onesCnt
		ediIdx--
		if esiIdx == ediIdx-127 {
			break
		}
	}

	// Build bit cursors for all 255 tree nodes (node 254 down to 0).
	var nodeWordIdx [256]int
	var nodeMask [256]uint32
	bitPos := -1
	for idx := 254; idx >= 0; idx-- {
		nodeWordIdx[idx] = bitPos >> 5
		nodeMask[idx] = 1 << uint(bitPos&31)
		bitPos += int(nodeCounts[idx])
	}

	// Reconstruct blockLen output bytes by walking all 8 levels of the wavelet tree.
	levelBase := [8]int{254, 252, 248, 240, 224, 192, 128, 0}
	out := make([]byte, blockLen)
	for i := uint32(0); i < blockLen; i++ {
		sym := 0
		for lv := 0; lv < 8; lv++ {
			ni := levelBase[lv] + sym
			m := bits.RotateLeft32(nodeMask[ni], 1)
			if m == 1 {
				nodeWordIdx[ni]++
			}
			nodeMask[ni] = m
			wi := nodeWordIdx[ni]
			if wi < 0 || wi >= len(bitsOut) {
				return nil, 0, fmt.Errorf("eri: wavelet bitstream cursor out of bounds (%d/%d)", wi, len(bitsOut))
			}
			bit := 0
			if (bitsOut[wi] & m) != 0 {
				bit = 1
			}
			sym = (sym << 1) | bit
		}
		out[i] = byte(sym)
	}

	return out, rd.pos, nil
}

// decodeWFC decodes ERI 5.1's linear-decay Windowed Frequency Count (WFC) +
// zero-run stream (eri_patched.bin @ 0x22510..0x22920).
func decodeWFC(buf []byte, origSize uint32) ([]byte, byte, bool, error) {
	if len(buf) < 5 {
		return nil, 0, false, fmt.Errorf("eri: WFC buffer too short (%d bytes)", len(buf))
	}
	n := len(buf)
	cfg := buf[n-1] ^ 0x06
	hasPostFilter := (cfg & 0x80) != 0
	al := (cfg & 0x7F) ^ 0x40
	step := int(((al - 1) & 0x3F) + 1)
	shiftBits := uint(al >> 6)

	edi := n - 4
	initECX := uint32(buf[edi]) | (uint32(buf[edi+1]) << 8) | (uint32(buf[edi+2]) << 16)
	var postFilterByte byte
	if hasPostFilter {
		if edi == 0 {
			return nil, 0, false, fmt.Errorf("eri: WFC truncated post-filter byte")
		}
		edi--
		postFilterByte = ^buf[edi]
	}

	maxHigh := byte(0xFF >> shiftBits)
	esc1 := maxHigh - 1
	esc1m1 := esc1 - 1
	lowMask := byte(0xFF >> (8 - shiftBits))
	lowBase := lowMask + 1

	// Meet-in-the-middle scan to locate sub-stream boundaries.
	var counts [4]int
	esi := 0
	ecx := int(initECX)
	for {
		if esi >= edi {
			return nil, 0, false, fmt.Errorf("eri: WFC header scan overrun (esi=%d edi=%d)", esi, edi)
		}
		b := buf[esi]
		esi++
		if (b & lowMask) == lowMask {
			ecx++
		}
		high := b >> shiftBits
		ecx += int(high)
		if high > esc1m1 {
			d := int(high - esc1m1)
			ecx += d
			counts[d+1]++
		}
		if esi+ecx == edi {
			break
		}
		edi--
		if edi < esi {
			return nil, 0, false, fmt.Errorf("eri: WFC tail scan overrun (esi=%d edi=%d)", esi, edi)
		}
		tb := buf[edi]
		if tb >= 0xFE {
			d := int(tb - 0xFE)
			ecx += d + 2
			counts[d]++
		}
		if esi+ecx == edi {
			break
		}
	}

	pHeadEnd := esi
	pTailEnd := edi
	pHigh1 := pTailEnd - counts[2]
	pHigh2 := pHigh1 - 2*counts[3]
	pTail2 := pHigh2 - 1
	pTail3 := pTail2 - 2*counts[0]

	pHead := 0
	pMid := esi
	pTail := n - 4
	if hasPostFilter {
		pTail--
	}

	// Initialize linked list 0 -> 1 -> ... -> 255 -> 0 with step copies of symbol 0 in window.
	var next [256]byte
	var score [256]int
	var cnt [256]int
	for i := 0; i < 256; i++ {
		next[i] = byte(i + 1)
	}
	cnt[0] = step
	score[0] = (step * (step + 1)) / 2
	var head byte

	initCap, err := archiveutil.CheckOutputSize(int64(origSize), 0)
	if err != nil {
		return nil, 0, false, fmt.Errorf("eri: %w", err)
	}
	maxOut := int(origSize) + 256
	outBuf := make([]byte, 256, 256+initCap)

	emitSym := func(sym byte, prevOfSym byte, isHead bool) error {
		if len(outBuf) >= maxOut {
			return fmt.Errorf("eri: WFC output exceeds original size %d", origSize)
		}
		outBuf = append(outBuf, sym)
		old := outBuf[len(outBuf)-(step+1)]
		cnt[old]--
		score[sym] += step
		cnt[sym]++

		if !isHead && sym != head {
			s := score[sym]
			cur := head
			var insPrev byte
			moved := false
			for guard := 0; guard < 256 && s < score[cur]; guard++ {
				insPrev = cur
				cur = next[cur]
				moved = true
			}
			if cur != sym {
				if !moved {
					next[prevOfSym] = next[sym]
					next[sym] = head
					head = sym
				} else {
					next[prevOfSym] = next[sym]
					next[insPrev] = sym
					next[sym] = cur
				}
			}
		}

		cur := head
		rem := step
		for guard := 0; guard < 256 && rem > 0; guard++ {
			c := cnt[cur]
			score[cur] -= c
			cur = next[cur]
			rem -= c
		}
		return nil
	}

	emitRank := func(rank byte) error {
		cur := head
		var prev byte
		steps := int(rank)
		if steps == 0 {
			steps = 256
		}
		for i := 0; i < steps; i++ {
			prev = cur
			cur = next[cur]
		}
		return emitSym(cur, prev, false)
	}

	for {
		if pHead >= n {
			return nil, 0, false, fmt.Errorf("eri: WFC pHead out of bounds")
		}
		b := buf[pHead]
		pHead++
		high := int(b >> shiftBits)
		var nSingle int
		if high < int(esc1) {
			nSingle = high
		} else if high == int(esc1) {
			if pHigh1 < 0 || pHigh1 >= n {
				return nil, 0, false, fmt.Errorf("eri: WFC pHigh1 out of bounds")
			}
			nSingle = int(buf[pHigh1]) + int(esc1)
			pHigh1++
		} else {
			if pHigh2 < 0 || pHigh2+counts[3] >= n {
				return nil, 0, false, fmt.Errorf("eri: WFC pHigh2 out of bounds")
			}
			lo := int(buf[pHigh2])
			hi := int(buf[pHigh2+counts[3]])
			pHigh2++
			nSingle = ((hi << 8) | lo) + 0x100 + int(esc1)
		}

		for j := 0; j < nSingle; j++ {
			if pMid >= n {
				return nil, 0, false, fmt.Errorf("eri: WFC pMid out of bounds")
			}
			r := buf[pMid] + 1
			pMid++
			if err := emitRank(r); err != nil {
				return nil, 0, false, err
			}
		}

		low := b & lowMask
		var r byte
		if low < lowMask {
			r = low + 1
		} else {
			if pMid >= n {
				return nil, 0, false, fmt.Errorf("eri: WFC pMid out of bounds")
			}
			r = buf[pMid] + lowBase
			pMid++
		}
		if err := emitRank(r); err != nil {
			return nil, 0, false, err
		}

		if pTail == pTailEnd {
			break
		}
		pTail--
		if pTail < 0 || pTail >= n {
			return nil, 0, false, fmt.Errorf("eri: WFC pTail out of bounds")
		}
		tb := buf[pTail]
		var zrun int
		if tb < 0xFE {
			zrun = int(tb)
		} else if tb == 0xFE {
			if pTail2-counts[0] < 0 || pTail2 >= n {
				return nil, 0, false, fmt.Errorf("eri: WFC pTail2 out of bounds")
			}
			b0 := int(buf[pTail2-counts[0]])
			b1 := int(buf[pTail2])
			pTail2--
			zrun = ((b1 << 8) | b0) + 0xFE
		} else {
			if pTail3-2*counts[1] < 0 || pTail3 >= n {
				return nil, 0, false, fmt.Errorf("eri: WFC pTail3 out of bounds")
			}
			b2 := int(buf[pTail3-2*counts[1]]) + 1
			b1 := int(buf[pTail3-counts[1]])
			b0 := int(buf[pTail3])
			pTail3--
			zrun = ((b2 << 16) | (b1 << 8) | b0) + 0xFE
		}

		for j := 0; j <= zrun; j++ {
			if err := emitSym(head, 0, true); err != nil {
				return nil, 0, false, err
			}
		}
		if pHead == pHeadEnd {
			break
		}
	}

	return outBuf[256:], postFilterByte, hasPostFilter, nil
}

// inverseBWT performs ERI 5.1's LF-mapping inverse Burrows-Wheeler Transform.
func inverseBWT(src []byte, primaryIdx uint32, forward bool) ([]byte, error) {
	n := len(src)
	if n == 0 {
		return nil, nil
	}
	if int(primaryIdx) > n {
		return nil, fmt.Errorf("eri: invalid BWT primary index %d > %d", primaryIdx, n)
	}
	var c [256]uint32
	for _, b := range src {
		c[b]++
	}
	var sum uint32
	for i := 0; i < 256; i++ {
		cnt := c[i]
		c[i] = sum
		sum += cnt
	}
	t := make([]uint32, n)
	for i, b := range src {
		t[i] = c[b]
		c[b]++
	}

	out := make([]byte, n)
	p := int(primaryIdx)
	idx := uint32(0)
	if !forward {
		if n-p > 0 {
			pos := (n - p) - 1
			for j := 0; j < n-p; j++ {
				out[pos] = src[idx]
				idx = t[idx]
				pos--
			}
		}
		pos := n - 1
		for j := 0; j < p; j++ {
			out[pos] = src[idx]
			idx = t[idx]
			pos--
		}
	} else {
		pos := p
		for j := 0; j < n-p; j++ {
			out[pos] = src[idx]
			idx = t[idx]
			pos++
		}
		pos = 0
		for j := 0; j < p; j++ {
			out[pos] = src[idx]
			idx = t[idx]
			pos++
		}
	}
	return out, nil
}

// unfilterX86 reverses ERI 5.1's 16-bit and 32-bit x86 CALL/JMP (E8/E9)
// relative-to-absolute address conversion post-filter (eri_patched.bin @ 0x23F1B..0x2403E).
func unfilterX86(plain []byte, postFilter byte, excBuf []byte, hasExc bool) {
	if len(plain) <= 0x24 {
		return
	}
	v := uint8(-int8(postFilter))
	is32 := v >= 0x17
	var u uint8
	if is32 {
		u = v - 0x15
	} else {
		u = v - 0x0F
	}
	filterE8 := (u & 2) != 0
	filterE9 := (u & 4) != 0

	nextExc := uint32(0xFFFFFFFF)
	excPos := 0
	readU24 := func() uint32 {
		if excPos+3 > len(excBuf) {
			return 0
		}
		val := uint32(excBuf[excPos]) | (uint32(excBuf[excPos+1]) << 8) | (uint32(excBuf[excPos+2]) << 16)
		excPos += 3
		return val
	}
	if hasExc {
		nextExc = readU24()
	}

	edx := 0x20
	ebp := uint32(len(plain) - 0x24)

	if is32 {
		i := uint32(0)
		rem := int(ebp)
		for rem > 0 {
			op := plain[edx+int(i)]
			i++
			if op != 0xE8 && op != 0xE9 {
				rem--
				continue
			}
			if edx+int(i)+4 > len(plain) {
				break
			}
			ebx := i - 1
			edi := binary.LittleEndian.Uint32(plain[edx+int(i) : edx+int(i)+4])
			if edi < ebp {
				edi -= ebx
			} else {
				edi += ebx
				if edi >= ebx {
					rem--
					continue
				}
				edi += ebp
				edi -= ebx
			}
			if ebx == nextExc {
				nextExc = ebx + readU24()
				rem--
				continue
			}
			if (op == 0xE8 && filterE8) || (op == 0xE9 && filterE9) {
				binary.LittleEndian.PutUint32(plain[edx+int(i):edx+int(i)+4], edi)
			}
			i += 4
			rem -= 4
			if rem <= 0 {
				break
			}
			rem--
		}
		return
	}

	// 16-bit x86 E8/E9 unfilter.
	i := uint32(0)
	run16 := func(count int, skipCheck bool) {
		rem := count
		for rem > 0 {
			op := plain[edx+int(i)]
			i++
			if op != 0xE8 && op != 0xE9 {
				rem--
				continue
			}
			if edx+int(i)+2 > len(plain) {
				break
			}
			ebx := i - 1
			di := binary.LittleEndian.Uint16(plain[edx+int(i) : edx+int(i)+2])
			if skipCheck || di < uint16(ebp) {
				di -= uint16(ebx)
			} else {
				di += uint16(ebx)
				if di >= uint16(ebx) {
					rem--
					continue
				}
				di += uint16(ebp)
				di -= uint16(ebx)
			}
			if ebx == nextExc {
				nextExc = ebx + readU24()
				rem--
				continue
			}
			if (op == 0xE8 && filterE8) || (op == 0xE9 && filterE9) {
				binary.LittleEndian.PutUint16(plain[edx+int(i):edx+int(i)+2], di)
			}
			i += 2
			rem -= 2
			if rem <= 0 {
				break
			}
			rem--
		}
	}

	if ebp < 0x10000 {
		first := int(0x10000 - ebp)
		if first > int(ebp) {
			first = int(ebp)
		}
		run16(first, false)
	}
	if rem := int(ebp) - int(i); rem > 0 {
		run16(rem, true)
	}
}

// eriChecksum computes ERI 5.1's 4-byte rolling additive/XOR checksum
// (eri_patched.bin @ 0x25CB9..0x25CF7).
func eriChecksum(data []byte) [4]byte {
	sum := [4]byte{0x9F, 0xAD, 0xAA, 0xA0}
	idx := 0
	for _, b := range data {
		sum[idx] += b
		idx = (idx + 1) & 3
		sum[idx] ^= b + 1
	}
	return sum
}

// decodePayload decompresses one general ERI 5.1 member payload.
func decodePayload(payload []byte, origSize uint32) ([]byte, error) {
	if _, err := archiveutil.CheckOutputSize(int64(origSize), 0); err != nil {
		return nil, fmt.Errorf("eri: %w", err)
	}
	if uint32(len(payload)) == origSize {
		out := make([]byte, len(payload))
		copy(out, payload)
		return out, nil
	}
	if len(payload) < 4 {
		return nil, fmt.Errorf("eri: truncated compressed payload (%d bytes)", len(payload))
	}

	b0, bh, b2, b3 := payload[0], payload[1], payload[2], payload[3]
	if bh < 0xF8 {
		return nil, fmt.Errorf("eri: unsupported specialized image compression mode (0x%02X)", bh)
	}

	p := 4
	runWFC := (bh & 0x02) != 0
	var postFilter byte
	hasPostFilter := false
	if !runWFC {
		if p >= len(payload) {
			return nil, fmt.Errorf("eri: truncated post-filter byte")
		}
		fb := byte(-int8(payload[p]))
		p++
		if fb != 0 {
			postFilter = fb
			hasPostFilter = true
		}
	}

	var excBuf []byte
	hasExc := (bh & 0x04) == 0
	if hasExc {
		if p+2 > len(payload) {
			return nil, fmt.Errorf("eri: truncated x86 exception count")
		}
		excCnt := int(binary.LittleEndian.Uint16(payload[p : p+2]))
		p += 2
		if p+excCnt*3 > len(payload) {
			return nil, fmt.Errorf("eri: truncated x86 exception table (%d entries)", excCnt)
		}
		excBuf = payload[p : p+excCnt*3]
		p += excCnt * 3
	}

	forward := (bh & 0x01) != 0
	primaryIdx := (uint32(b0) << 16) | (uint32(b3) << 8) | uint32(b2)

	maxStage1 := origSize + 65536
	var stage1 []byte
	for p < len(payload) {
		remMax := maxStage1 - uint32(len(stage1))
		if remMax == 0 {
			return nil, fmt.Errorf("eri: stage1 output exceeds bound")
		}
		blk, consumed, err := decodeStage1Block(payload[p:], remMax)
		if err != nil {
			return nil, err
		}
		if consumed <= 0 {
			return nil, fmt.Errorf("eri: stage1 made no forward progress")
		}
		stage1 = append(stage1, blk...)
		p += consumed
	}

	bwtIn := stage1
	if runWFC {
		var wfcPF byte
		var wfcHasPF bool
		var err error
		bwtIn, wfcPF, wfcHasPF, err = decodeWFC(stage1, origSize)
		if err != nil {
			return nil, err
		}
		if wfcHasPF {
			postFilter = wfcPF
			hasPostFilter = true
		}
	}

	if uint32(len(bwtIn)) != origSize {
		return nil, fmt.Errorf("eri: decoded BWT input length %d != expected %d", len(bwtIn), origSize)
	}

	plain, err := inverseBWT(bwtIn, primaryIdx, forward)
	if err != nil {
		return nil, err
	}

	if hasPostFilter {
		if postFilter >= 0xF0 {
			lag := 256 - int(postFilter)
			archiveutil.UndoDelta(plain, lag)
		} else {
			unfilterX86(plain, postFilter, excBuf, hasExc)
		}
	}

	return plain, nil
}
