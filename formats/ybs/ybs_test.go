package ybs

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

// ---------------------------------------------------------------------------
// Complete YBS 0.03f Reference Test Encoder (BWT fwd/rev + DC + 24-bit RC + E8/E9)
// ---------------------------------------------------------------------------

type lsbWriter struct {
	out      []byte
	buf      uint32
	bitCount uint
}

func (w *lsbWriter) writeBits(val uint32, n uint) {
	if n == 0 {
		return
	}
	w.buf |= (val & ((uint32(1) << n) - 1)) << w.bitCount
	w.bitCount += n
	for w.bitCount > 8 {
		w.out = append(w.out, byte(w.buf))
		w.buf >>= 8
		w.bitCount -= 8
	}
}

func (w *lsbWriter) flushBits() {
	if w.bitCount > 0 {
		w.out = append(w.out, byte(w.buf))
		w.buf = 0
		w.bitCount = 0
	}
}

func (w *lsbWriter) writeBytes(p []byte) {
	w.flushBits()
	w.out = append(w.out, p...)
}

func (w *lsbWriter) writeUint32LE(v uint32) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	w.writeBytes(b[:])
}

type rangeEncoder struct {
	out     []byte
	low     uint32
	rng     uint32
	ffCount uint32
	cached  byte
}

func newRangeEncoder() *rangeEncoder {
	return &rangeEncoder{
		rng:    0xFFFFFF,
		cached: 0x12,
	}
}

func (re *rangeEncoder) emitCarry(carry bool) {
	if !carry {
		return
	}
	if re.ffCount == 0 {
		re.cached++
		return
	}
	re.out = append(re.out, re.cached+1)
	for re.ffCount--; re.ffCount > 0; re.ffCount-- {
		re.out = append(re.out, 0x00)
	}
	re.cached = 0x00
}

func (re *rangeEncoder) emitByte(b byte) {
	if b == 0xFF {
		re.ffCount++
		return
	}
	re.out = append(re.out, re.cached)
	for ; re.ffCount > 0; re.ffCount-- {
		re.out = append(re.out, 0xFF)
	}
	re.cached = b
}

func (re *rangeEncoder) encodeUniform(sym, total uint32) {
	ebx := total
	shift := uint(32)
	for ebx <= re.rng {
		ebx <<= 8
		shift -= 8
	}
	q := (uint64(re.rng) << 32) / uint64(ebx)
	if q&0xFF000000 != 0 {
		shift -= 8
		q >>= 8
	}
	re.rng = uint32(q)

	val := (uint64(re.low) << shift) + uint64(sym)*uint64(re.rng)
	re.low = uint32(val & 0xFFFFFF)
	top := val >> 24
	carryBit := uint64(1) << shift
	re.emitCarry((top & carryBit) != 0)
	for n := int(shift/8) - 1; n >= 0; n-- {
		re.emitByte(byte(top >> uint(n*8)))
	}
}

func (re *rangeEncoder) encodeFreq(lowCum, symFreq, total uint32) {
	step := re.rng / total
	rem := re.rng % total
	if lowCum == 0 {
		re.rng = symFreq*step + rem
	} else {
		re.low += rem + lowCum*step
		re.rng = symFreq * step
	}
	if re.low&0xFF000000 != 0 {
		re.emitCarry(true)
		re.low &= 0xFFFFFF
	}
	for re.rng < 0x10000 {
		re.emitByte(byte(re.low >> 16))
		re.low = (re.low << 8) & 0xFFFFFF
		re.rng <<= 8
	}
}

func (re *rangeEncoder) encodeModel(m *freqModel, sym uint32) {
	var lowCum uint32
	for i := uint32(0); i < sym; i++ {
		lowCum += m.freqs[i]
	}
	re.encodeFreq(lowCum, m.freqs[sym], m.total)
	m.total += m.inc
	m.freqs[sym] += m.inc
	if m.total&0x2000 != 0 {
		var tot uint32
		for i := uint32(0); i < m.n; i++ {
			v := (m.freqs[i] + 1) >> 1
			m.freqs[i] = v
			tot += v
		}
		m.total = tot
	}
}

func (re *rangeEncoder) flush() []byte {
	re.out = append(re.out, re.cached)
	for ; re.ffCount > 0; re.ffCount-- {
		re.out = append(re.out, 0xFF)
	}
	re.out = append(re.out, byte(re.low>>16), byte(re.low>>8), byte(re.low))
	return re.out
}

func (re *rangeEncoder) encodeFreqTable(freq [256]uint32) {
	var cdf [257]uint32
	for i := 0; i < 256; i++ {
		cdf[i+1] = cdf[i] + freq[i]
	}
	p0 := uint32(8)
	ptot := uint32(16)
	for step := 256; step > 1; step >>= 1 {
		half := step >> 1
		for lo := 0; lo < 256; lo += step {
			tot := cdf[lo+step] - cdf[lo]
			if tot == 0 {
				continue
			}
			v := cdf[lo+half] - cdf[lo]
			q := (tot + 2) >> 2
			if q == 0 {
				re.encodeUniform(v, tot+1)
			} else if v < q || v > tot-q {
				re.encodeFreq(p0, ptot-p0, ptot)
				if v < q {
					re.encodeUniform(v, 2*q)
				} else {
					re.encodeUniform(v-(tot-2*q+1), 2*q)
				}
				ptot += 2
			} else {
				re.encodeFreq(0, p0, ptot)
				re.encodeUniform(v-q, tot-2*q+1)
				p0 += 2
				ptot += 2
			}
		}
	}
}

func (s *dcState) encodeDistance(re *rangeEncoder, ctx int, val uint32) uint32 {
	sym := uint32(bitLen32(val))
	re.encodeModel(&s.models[ctx], sym)
	switch {
	case sym <= 1:
		// nothing extra
	case sym == 2:
		re.encodeModel(&s.ex2, val&1)
	case sym == 3:
		re.encodeModel(&s.ex4, val&3)
	case sym == 4:
		re.encodeModel(&s.ex8, val&7)
	default:
		hi3 := (val >> (sym - 4)) & 7
		loMask := uint32(0xFFFFFF) >> uint(28-sym)
		re.encodeModel(&s.ex8b, hi3)
		re.encodeUniform(val&loMask, loMask+1)
	}
	return sym
}

func (s *dcState) encodeDC(src []byte) []byte {
	n := uint32(len(src))
	var freq [256]uint32
	for _, b := range src {
		freq[b]++
	}
	re := newRangeEncoder()
	re.encodeFreqTable(freq)

	s.initModels(uint32(bitLen32(n)) + 1)

	// Build per-symbol occurrence index lists (in negative indices -n..-1).
	occ := make([][]int32, 256)
	for i, b := range src {
		occ[b] = append(occ[b], int32(i)-int32(n))
	}
	occIdx := make([]int, 256)

	var w, sum [256]uint32
	for i := 0; i < 256; i++ {
		w[i] = 8
		sum[i] = 128
	}

	var nextSym [256]byte
	var nextPos [257]int32
	nextPos[256] = 0x7FFFFFF
	negSize := -int32(n)

	// Phase 1: encode first occurrences.
	for c := 0; c < 256; c++ {
		nextSym[c] = byte(c)
		nextPos[c] = 1
		if len(occ[c]) == 0 {
			continue
		}
		actualPos := occ[c][0]
		occIdx[c] = 1

		// Count how many earlier-placed symbols occupy positions < actualPos.
		passed := 0
		for j := 0; j < c && nextPos[j] < actualPos; j++ {
			passed++
		}
		if !(c == 255 && nextPos[0] != negSize) {
			ctx := 11
			if s.runMetric > 4 {
				ctx = 47
			}
			encodedVal := uint32(actualPos - int32(passed) - negSize)
			sym := s.encodeDistance(re, ctx, encodedVal)
			s.updateStats(byte(c), sym, 16, &w, &sum)
		}

		// Insert (actualPos, byte(c)) at index passed.
		curPos := actualPos
		curSym := byte(c)
		for k := passed; k < c; k++ {
			nextPos[k], curPos = curPos, nextPos[k]
			nextSym[k], curSym = curSym, nextSym[k]
		}
		nextPos[c] = curPos
		nextSym[c] = curSym
	}

	// Phase 2: encode subsequent distances.
	curSym := nextSym[0]
	nextStop := nextPos[1] - 1
	for pos := negSize; pos < 0; pos++ {
		if pos < nextStop {
			occIdx[curSym]++
			continue
		}
		if occIdx[curSym] >= len(occ[curSym]) {
			copy(nextSym[0:255], nextSym[1:256])
			copy(nextPos[0:255], nextPos[1:256])
			nextPos[255] = 1
			curSym = nextSym[0]
			nextStop = nextPos[1] - 1
			continue
		}
		nextActual := occ[curSym][occIdx[curSym]]
		occIdx[curSym]++

		flag := byte(0)
		if nextPos[2] > pos+2 {
			flag = 1
		}
		neighborAvg := s.avg[nextSym[1]]
		if flag == 0 && nextPos[3] > pos+3 {
			if a2 := s.avg[nextSym[2]]; neighborAvg > a2 {
				neighborAvg = a2
			}
			flag = 2
		}
		prevAvg := s.avg[curSym]
		ctx := int(prevAvg)
		if ctx > 11 {
			ctx = 11
		}
		switch {
		case flag&1 != 0 && neighborAvg > 1:
			ctx += 12
			if neighborAvg > 3 {
				ctx += 12
			}
		case flag&1 == 0 && flag == 2 && neighborAvg > 2:
			ctx += 12
		default:
			if s.runMetric > 4 {
				ctx += 36
			}
		}

		// Bubble forward to count how many active entries lie before nextActual.
		i := 1
		for nextPos[i] < nextActual {
			nextPos[i-1] = nextPos[i]
			nextSym[i-1] = nextSym[i]
			i++
		}
		passed := i - 1
		d := uint32(nextActual - (pos + 1) - int32(passed))
		sym := s.encodeDistance(re, ctx, d)
		s.updateStats(curSym, sym, prevAvg, &w, &sum)

		nextPos[i-1] = nextActual
		nextSym[i-1] = curSym
		curSym = nextSym[0]
		nextStop = nextPos[1] - 1
	}

	return re.flush()
}

func forwardBWT(src []byte, bwtRev bool) (out []byte, primaryIdx uint32) {
	n := len(src)
	sa := make([]int, n)
	for i := range sa {
		sa[i] = i
	}
	if bwtRev {
		// Suffix array of src with implicit '$' < 0x00 at EOF.
		sort.Slice(sa, func(a, b int) bool {
			ia, ib := sa[a], sa[b]
			for ia < n && ib < n {
				if src[ia] != src[ib] {
					return src[ia] < src[ib]
				}
				ia++
				ib++
			}
			return ia > ib // shorter suffix (hits '$' first) sorts earlier
		})
		out = make([]byte, n)
		for rank, pos := range sa {
			if pos == 0 {
				primaryIdx = uint32(rank)
				out[rank] = src[n-1]
			} else {
				out[rank] = src[pos-1]
			}
		}
		return out, primaryIdx
	}

	// bwtRev == false: suffix array of reversed(src) with implicit '$' < 0x00.
	rev := make([]byte, n)
	for i := 0; i < n; i++ {
		rev[i] = src[n-1-i]
	}
	sort.Slice(sa, func(a, b int) bool {
		ia, ib := sa[a], sa[b]
		for ia < n && ib < n {
			if rev[ia] != rev[ib] {
				return rev[ia] < rev[ib]
			}
			ia++
			ib++
		}
		return ia > ib
	})
	out = make([]byte, n)
	for rank, pos := range sa {
		if pos == 0 {
			primaryIdx = uint32(rank)
			out[rank] = rev[n-1] // src[0]
		} else {
			out[rank] = rev[pos-1]
		}
	}
	return out, primaryIdx
}

func applyE8E9Filter(buf []byte, fileOffset, fileSize uint32, filterType uint8, escE8, escE9 byte) {
	if len(buf) <= 4 || filterType == 0 {
		return
	}
	limit := len(buf) - 4
	pos := fileOffset
	for i := 0; i < limit; i, pos = i+1, pos+1 {
		op := buf[i]
		if op == 0xE8 || (filterType != 3 && op == 0xE9) {
			rel := binary.LittleEndian.Uint32(buf[i+1 : i+5])
			if rel == 0 {
				continue
			}
			top := buf[i+4]
			ok := (top == 0x00 && rel+pos < fileSize) || (top == 0xFF && pos > -rel)
			if !ok {
				continue
			}
			addr := rel + pos
			if op == 0xE8 {
				buf[i+1] = escE8
				buf[i+2] = byte(addr>>16) ^ 0xAA
			} else {
				buf[i+1] = escE9
				buf[i+2] = byte(addr>>16) ^ 0x99
			}
			buf[i+3] = byte(addr >> 8)
			buf[i+4] = byte(addr)
			i += 4
			pos += 4
		}
	}
}

type testFileSpec struct {
	name       string
	data       []byte
	mtime      uint32
	filterType uint8
	escE8      byte
	escE9      byte
}

type testArcOpts struct {
	blockUnits     uint32
	noFilter       bool
	multiSubBlocks bool
	skipBWT        bool
	bwtRev         bool
	rawEntropy     bool
	storedSubBlock bool
	e8e9Enabled    bool
	splitSubBlock  int // if > 0 and multiSubBlocks, split block into sub-blocks of this size
}

func buildTestYBS(files []testFileSpec, opts testArcOpts) []byte {
	if opts.blockUnits == 0 {
		opts.blockUnits = 1
	}
	maxBlockSize := opts.blockUnits << 11
	maxBlockBits := bitLen32(maxBlockSize)

	w := &lsbWriter{}
	w.writeBytes([]byte(magic))
	w.writeBits(opts.blockUnits, 14)
	if opts.noFilter {
		w.writeBits(1, 1)
	} else {
		w.writeBits(0, 1)
		w.writeBits(0, 1) // flag45
		if opts.multiSubBlocks {
			w.writeBits(1, 1)
		} else {
			w.writeBits(0, 1)
		}
	}
	if opts.skipBWT {
		w.writeBits(1, 1)
	} else {
		w.writeBits(0, 1)
		if opts.bwtRev {
			w.writeBits(0, 1) // XOR 1 => bwtRev=true
		} else {
			w.writeBits(1, 1) // XOR 1 => bwtRev=false
		}
	}
	if opts.rawEntropy {
		w.writeBits(1, 1)
	} else {
		w.writeBits(0, 1)
	}
	if !opts.noFilter {
		if opts.e8e9Enabled {
			w.writeBits(1, 1)
		} else {
			w.writeBits(0, 1)
		}
		w.writeBits(0, 1) // extraChunkFlag
	}
	w.flushBits()

	// File table.
	for _, f := range files {
		w.writeBytes([]byte(f.name))
		w.writeBytes([]byte{0})
		w.writeUint32LE(uint32(len(f.data)))
		w.writeUint32LE(f.mtime)
		w.writeUint32LE(f.mtime)
	}
	w.writeBytes([]byte{0})

	fileIdxBits := uint(0)
	if len(files) > 1 {
		fileIdxBits = bitLen32(uint32(len(files) - 1))
	}

	// Emit blocks covering all files sequentially (splitting across blocks at maxBlockSize).
	enc := newDCState()
	type fileCursor struct {
		off int
	}
	cursors := make([]fileCursor, len(files))

	fi := 0
	for fi < len(files) {
		var blockChunks []chunkDesc
		var blockData []byte
		for fi < len(files) {
			rem := len(files[fi].data) - cursors[fi].off
			if rem == 0 {
				if len(files[fi].data) == 0 && len(blockChunks) == 0 {
					// Emit 0-byte chunk for empty file.
					blockChunks = append(blockChunks, chunkDesc{fileIdx: fi, origLen: 0, decLen: 0})
					fi++
					continue
				}
				fi++
				continue
			}
			space := int(maxBlockSize) - len(blockData)
			if space == 0 {
				break
			}
			take := rem
			if take > space {
				take = space
			}
			raw := make([]byte, take)
			copy(raw, files[fi].data[cursors[fi].off:cursors[fi].off+take])

			cd := chunkDesc{
				fileIdx:    fi,
				origLen:    uint32(take),
				decLen:     uint32(take),
				filterType: files[fi].filterType,
				escE8:      files[fi].escE8,
				escE9:      files[fi].escE9,
			}
			if !opts.noFilter && opts.e8e9Enabled && cd.origLen > 0x7FF && cd.filterType != 0 {
				applyE8E9Filter(raw, uint32(cursors[fi].off), uint32(len(files[fi].data)), cd.filterType, cd.escE8, cd.escE9)
			}
			blockData = append(blockData, raw...)
			blockChunks = append(blockChunks, cd)
			cursors[fi].off += take
			if cursors[fi].off >= len(files[fi].data) {
				fi++
			} else {
				break // file split across blocks -> must be last chunk of this block
			}
		}
		if len(blockChunks) == 0 {
			break
		}

		// Write block header.
		if fileIdxBits > 0 {
			w.writeBits(uint32(len(blockChunks)-1), fileIdxBits)
		}
		remTrack := make([]int, len(files))
		for i := range files {
			remTrack[i] = len(files[i].data) - cursors[i].off
		}
		for _, cd := range blockChunks {
			remTrack[cd.fileIdx] += int(cd.origLen)
		}
		for idx, cd := range blockChunks {
			if fileIdxBits > 0 {
				w.writeBits(uint32(cd.fileIdx), fileIdxBits)
			}
			if idx == len(blockChunks)-1 {
				if int(cd.origLen) == remTrack[cd.fileIdx] {
					w.writeBits(1, 1)
				} else {
					w.writeBits(0, 1)
					bw := bitLen32(uint32(remTrack[cd.fileIdx]))
					if bw > maxBlockBits {
						bw = maxBlockBits
					}
					w.writeBits(cd.origLen, bw)
				}
			}
			w.writeBits(1, 1) // decLen == origLen
			remTrack[cd.fileIdx] -= int(cd.origLen)
			if !opts.noFilter && opts.e8e9Enabled && cd.origLen > 0x7FF {
				w.writeBits(uint32(cd.filterType), 2)
				switch cd.filterType {
				case 1:
					w.writeBits(uint32(cd.escE9), 8)
					w.writeBits(uint32(cd.escE8), 8)
				case 2, 3:
					w.writeBits(uint32(cd.escE8), 8)
				}
			}
		}

		// Partition sub-blocks.
		totalLen := uint32(len(blockData))
		var subs []subBlockDesc
		if !opts.multiSubBlocks {
			subs = []subBlockDesc{{off: 0, size: totalLen, bwtRev: opts.bwtRev}}
		} else {
			off := uint32(0)
			for off < totalLen {
				sz := totalLen - off
				if opts.splitSubBlock > 0 && uint32(opts.splitSubBlock) < sz {
					sz = uint32(opts.splitSubBlock)
				}
				w.writeBits(sz, bitLen32(totalLen-off))
				subs = append(subs, subBlockDesc{off: off, size: sz, bwtRev: opts.bwtRev})
				off += sz
			}
		}
		w.flushBits()

		// Encode each sub-block.
		for _, sb := range subs {
			if sb.size == 0 {
				continue
			}
			subData := blockData[sb.off : sb.off+sb.size]
			stored := opts.storedSubBlock || sb.size <= 15
			var bwtOut []byte
			var primaryIdx uint32
			if !opts.skipBWT {
				if stored {
					w.writeBits(1, 1)
				} else {
					w.writeBits(0, 1)
					bwtOut, primaryIdx = forwardBWT(subData, sb.bwtRev)
					w.writeBits(primaryIdx, bitLen32(sb.size))
				}
			}
			w.flushBits()

			if opts.rawEntropy || stored {
				if !opts.skipBWT && !stored {
					w.writeBytes(bwtOut)
				} else {
					w.writeBytes(subData)
				}
			} else {
				toDC := bwtOut
				if opts.skipBWT {
					toDC = subData
				}
				w.writeBytes(enc.encodeDC(toDC))
			}
		}

		// Block CRC-32 IEEE (or 1 for empty block).
		crc := uint32(1)
		if len(blockData) > 0 {
			crc = crc32.ChecksumIEEE(blockData)
		}
		w.writeUint32LE(crc)
	}
	return w.out
}

func TestYBSBWTReverseAndForwardRoundTrip(t *testing.T) {
	// Include all byte values 0x00..0xFF, runs, repetitive English text, and binary data
	// so every Distance Coding branch (Phase 1 c==255 shortcut, Phase 2 runs, context
	// 0..47, extra models ex2/ex4/ex8/ex8b + uniform tail, and model halving >= 8192)
	// is exercised.
	var rich []byte
	phrase := []byte("The quick brown fox jumps over the lazy dog! Distance coding + BWT + 24-bit range coder.\n")
	for i := 0; i < 40; i++ {
		rich = append(rich, phrase...)
	}
	for i := 0; i < 256; i++ {
		rich = append(rich, byte(i), byte(i), byte(255-i))
	}
	// Add a long single-byte run and a sparse pattern.
	rich = append(rich, bytes.Repeat([]byte{'Z'}, 300)...)
	for i := 0; i < 500; i++ {
		rich = append(rich, byte((i*37+13)&0xFF))
	}

	cases := []struct {
		name string
		opts testArcOpts
	}{
		{
			name: "bwt_rev_default_multi_subblock",
			opts: testArcOpts{blockUnits: 4, multiSubBlocks: true, bwtRev: true, splitSubBlock: 2500},
		},
		{
			name: "bwt_fwd_multi_block_model_carryover",
			opts: testArcOpts{blockUnits: 1, multiSubBlocks: false, bwtRev: false},
		},
		{
			name: "skip_bwt_dc_only",
			opts: testArcOpts{blockUnits: 2, skipBWT: true},
		},
		{
			name: "raw_entropy_with_bwt",
			opts: testArcOpts{blockUnits: 2, bwtRev: true, rawEntropy: true},
		},
		{
			name: "stored_subblock",
			opts: testArcOpts{blockUnits: 4, bwtRev: true, storedSubBlock: true},
		},
	}

	f := New()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := []testFileSpec{
				{name: "alpha.txt", data: rich, mtime: 1700000000},
				{name: "sub/single_byte.bin", data: bytes.Repeat([]byte{'A'}, 200), mtime: 1700000100},
				{name: "empty.dat", data: []byte{}, mtime: 1700000200},
				{name: "tiny.txt", data: []byte("hi!"), mtime: 1700000300},
			}
			arc := buildTestYBS(files, tc.opts)

			if f.Probe(bytes.NewReader(arc), int64(len(arc))).Confidence == format.ConfidenceNone {
				t.Fatalf("Probe rejected valid YBS archive (%d bytes)", len(arc))
			}

			entries, err := f.List(bytes.NewReader(arc), int64(len(arc)), format.ExtractOptions{})
			if err != nil {
				t.Fatalf("List failed: %v", err)
			}
			if len(entries) != len(files) {
				t.Fatalf("List count = %d, want %d", len(entries), len(files))
			}

			sink := testutil.NewMemorySink()
			if err := f.Extract(bytes.NewReader(arc), int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
				t.Fatalf("Extract failed: %v", err)
			}
			for _, want := range files {
				got, ok := sink.Files[want.name]
				if !ok {
					t.Fatalf("missing extracted file %q", want.name)
				}
				if !bytes.Equal(got, want.data) {
					t.Fatalf("file %q mismatch: got %d bytes, want %d bytes", want.name, len(got), len(want.data))
				}
			}
		})
	}
}

func TestYBSE8E9FilterRoundTrip(t *testing.T) {
	// Synthesize a 4 KiB x86-like binary containing forward and backward E8 CALL
	// and E9 JMP instructions, testing all 3 filter types (1=two-esc, 2=shared-esc, 3=E8-only).
	makeExeLike := func() []byte {
		buf := make([]byte, 4096)
		for i := range buf {
			buf[i] = 0x90 // NOP
		}
		// Forward CALL at offset 100 -> target 2000 (rel = 1900)
		buf[100] = 0xE8
		binary.LittleEndian.PutUint32(buf[101:105], 1900)
		// Forward JMP at offset 300 -> target 3500 (rel = 3200)
		buf[300] = 0xE9
		binary.LittleEndian.PutUint32(buf[301:305], 3200)
		// Backward CALL at offset 2500 -> target 500 (rel = -2000)
		neg2000 := int32(-2000)
		buf[2500] = 0xE8
		binary.LittleEndian.PutUint32(buf[2501:2505], uint32(neg2000))
		// Backward JMP at offset 3200 -> target 800 (rel = -2400)
		neg2400 := int32(-2400)
		buf[3200] = 0xE9
		binary.LittleEndian.PutUint32(buf[3201:3205], uint32(neg2400))
		// Out-of-range CALL (should be left untouched)
		buf[1500] = 0xE8
		binary.LittleEndian.PutUint32(buf[1501:1505], 0x12345678)
		return buf
	}

	exe := makeExeLike()
	f := New()
	for _, ft := range []uint8{1, 2, 3} {
		files := []testFileSpec{
			{
				name:       "PROG.EXE",
				data:       exe,
				mtime:      1700000000,
				filterType: ft,
				escE8:      0x55,
				escE9:      0x66,
			},
		}
		if ft != 1 {
			files[0].escE9 = files[0].escE8
		}
		arc := buildTestYBS(files, testArcOpts{
			blockUnits:     1, // 2048 -> splits 4096-byte file across 2 blocks to test non-zero fileOffset!
			multiSubBlocks: true,
			bwtRev:         true,
			e8e9Enabled:    true,
		})
		sink := testutil.NewMemorySink()
		if err := f.Extract(bytes.NewReader(arc), int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
			t.Fatalf("filterType=%d Extract failed: %v", ft, err)
		}
		if !bytes.Equal(sink.Files["PROG.EXE"], exe) {
			t.Fatalf("filterType=%d extracted EXE mismatch", ft)
		}
	}
}

func TestYBSRealSembianceSampleAndErrors(t *testing.T) {
	f := New()

	// Real Sembiance corpus sample (if present on disk).
	samplePath := filepath.Join("..", "..", "corpus", "wild", "sembiance", "archive", "ybs", "DEXVERT.YBS")
	if data, err := os.ReadFile(samplePath); err == nil {
		if f.Probe(bytes.NewReader(data), int64(len(data))).Confidence == format.ConfidenceNone {
			t.Fatalf("Probe rejected real DEXVERT.YBS")
		}
		sink := testutil.NewMemorySink()
		if err := f.Extract(bytes.NewReader(data), int64(len(data)), sink, format.ExtractOptions{}); err != nil {
			t.Fatalf("Extract(DEXVERT.YBS) failed: %v", err)
		}
		got, ok := sink.Files["DEXVERT.TXT"]
		if !ok {
			t.Fatalf("DEXVERT.TXT not found in extracted files: %v", sink.Order)
		}
		if string(got) != "Hello, World!\n" {
			t.Fatalf("DEXVERT.TXT = %q, want %q", string(got), "Hello, World!\n")
		}
	}

	// Build a compressed sample for CRC corruption and truncation fuzzing.
	arc := buildTestYBS([]testFileSpec{
		{name: "test.txt", data: bytes.Repeat([]byte("YBS compression test!\n"), 20), mtime: 1700000000},
	}, testArcOpts{blockUnits: 1, bwtRev: true})

	// Bad CRC must fail cleanly.
	badCRC := append([]byte(nil), arc...)
	badCRC[len(badCRC)-1] ^= 0xFF
	if err := f.Extract(bytes.NewReader(badCRC), int64(len(badCRC)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatal("expected CRC mismatch error, got nil")
	}

	// Every prefix truncation must fail cleanly without panicking.
	for cut := 0; cut < len(arc); cut++ {
		if err := f.Extract(bytes.NewReader(arc[:cut]), int64(cut), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
			t.Fatalf("expected error on truncation to %d/%d bytes, got nil", cut, len(arc))
		}
	}

	// Probe negative tests.
	for _, neg := range [][]byte{
		[]byte("YBS\x00\x00\x00foo\x00123456789012\x001234"),
		[]byte("YBS\x01\x00\xC0foo\x00123456789012\x001234"),
		[]byte("YBS\x01\x00\x11\x01\x02\x03\x00123456789012\x001234"),
	} {
		if f.Probe(bytes.NewReader(neg), int64(len(neg))).Confidence != format.ConfidenceNone {
			t.Fatalf("Probe accepted invalid input %q", neg)
		}
	}
}
