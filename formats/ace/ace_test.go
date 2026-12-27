package ace

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/bits"
	"testing"

	"github.com/sourcekris/goExtract/internal/extract"
	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

// aceBitWriter packs bits MSB-first into 32-bit little-endian words (matching aceBitStream).
type aceBitWriter struct {
	words []uint32
	cur   uint32
	nbits int
}

func (w *aceBitWriter) writeBits(v uint32, n int) {
	for i := n - 1; i >= 0; i-- {
		w.cur = (w.cur << 1) | ((v >> uint(i)) & 1)
		w.nbits++
		if w.nbits == 32 {
			w.words = append(w.words, w.cur)
			w.cur = 0
			w.nbits = 0
		}
	}
}

func (w *aceBitWriter) flush() []byte {
	if w.nbits > 0 {
		w.words = append(w.words, w.cur<<uint(32-w.nbits))
		w.cur = 0
		w.nbits = 0
	}
	out := make([]byte, len(w.words)*4)
	for i, word := range w.words {
		binary.LittleEndian.PutUint32(out[i*4:i*4+4], word)
	}
	return out
}

// writeUniformTree encodes a Huffman tree where every symbol 0..numSyms-1 has
// the same fixed bit width (so symbol s maps directly to code s in width bits).
func writeUniformTree(bw *aceBitWriter, numSyms int, width int) map[int]uint32 {
	// numWidths = numSyms -> encode (numSyms - 1) in 9 bits.
	bw.writeBits(uint32(numSyms-1), 9)
	// lowerWidth = width - 1, upperWidth = 2 -> raw width = 1 for all symbols
	// delta sequence: first symbol = 1, remaining = 0 -> (1 + 0) % 2 = 1 -> + lowerWidth = width!
	bw.writeBits(uint32(width-1), 4) // lowerWidth
	bw.writeBits(2, 4)               // upperWidth = 2
	// widthWidths for symbols 0, 1, 2 (3 values * 3 bits each):
	// sym 0 -> len 2 (code 00), sym 1 -> len 2 (code 01), sym 2 -> len 1 (code 1)
	// Wait: let's check _make_tree for widths [2, 2, 1]:
	// aceQuicksort([2,2,1], [0,1,2]) -> keys=[2,2,1], vals=[?, ?, 2]
	// Actually simpler: widths [1, 1, 0] -> only 0 and 1 used (sym 0 = 1-bit, sym 1 = 1-bit)!
	// Check aceQuicksort([1, 1, 0], [0, 1, 2]):
	// m=0 -> newLeft=2, newRight=2 -> [1,1,0] [0,1,2]. Reversed used: [1, 0] -> code 0=sym1, code 1=sym0!
	bw.writeBits(1, 3) // width[0] = 1
	bw.writeBits(1, 3) // width[1] = 1
	bw.writeBits(0, 3) // width[2] = 0
	// Emit widths: first = sym 1 (code 0), rest = sym 0 (code 1) -> after mod-2 prefix sum, all = 1 -> + (width-1) = width!
	bw.writeBits(0, 1) // sym 1
	for i := 1; i < numSyms; i++ {
		bw.writeBits(1, 1) // sym 0
	}

	// Reconstruct exact symbol -> code mapping using makeHuffTree so test matches quicksort ordering.
	widths := make([]int, numSyms)
	for i := range widths {
		widths[i] = width
	}
	tree, err := makeHuffTree(widths, lzMaxCodeWidth)
	if err != nil {
		panic(err)
	}
	symToCode := make(map[int]uint32, numSyms)
	shift := uint(lzMaxCodeWidth - width)
	for code := 0; code < len(tree.codes); code += 1 << shift {
		symToCode[tree.codes[code]] = uint32(code) >> shift
	}
	return symToCode
}

func encodeTestAceLZ77(plain []byte, blocked bool, exeFilter bool) []byte {
	var bw aceBitWriter
	// Encode 284 main codes with width 9 (2^9 = 512 >= 284) and 255 len codes with width 8.
	mainMap := writeUniformTree(&bw, 284, 9)
	lenMap := writeUniformTree(&bw, 255, 8)

	// Build sequence of ops: if exeFilter, emit TYPECODE -> MODE_LZ77_EXE (rel32), then literals + matches.
	data := append([]byte(nil), plain...)
	if exeFilter {
		// Pre-patch 0xE8 rel32 forward (adding position) so decoder reverses it back to plain!
		for i := 0; i+4 < len(data); {
			if data[i] == 0xE8 {
				rel := binary.LittleEndian.Uint32(data[i+1 : i+5])
				rel += uint32(i)
				binary.LittleEndian.PutUint32(data[i+1:i+5], rel)
				i += 5
			} else {
				i++
			}
		}
	}

	type op struct {
		isMode  bool
		isMatch bool
		lit     byte
		dist    int
		mLen    int
	}
	var ops []op
	if blocked && exeFilter {
		ops = append(ops, op{isMode: true})
	}
	for i := 0; i < len(data); {
		if i >= 8 && i+8 <= len(data) && bytes.Equal(data[i:i+8], data[i-8:i]) {
			ops = append(ops, op{isMatch: true, dist: 8, mLen: 8})
			i += 8
		} else {
			ops = append(ops, op{lit: data[i]})
			i++
		}
	}

	// Block symbol count (15 bits)
	bw.writeBits(uint32(len(ops)), 15)
	for _, o := range ops {
		if o.isMode {
			bw.writeBits(mainMap[lzTypeCode], 9)
			bw.writeBits(modeLZ77Exe, 8)
			bw.writeBits(1, 8) // exeMode = 1 (rel32)
			continue
		}
		if !o.isMatch {
			bw.writeBits(mainMap[int(o.lit)], 9)
			continue
		}
		// dist = 8 -> copyDist = 7 -> bits = 3 (1<<2 + 3 = 7) -> sym = 260 + 3 = 263
		bw.writeBits(mainMap[263], 9)
		bw.writeBits(3, 2) // 7 - 4 = 3
		// copyDist = 7 <= 255 -> lenSym = mLen - 2 = 6
		bw.writeBits(lenMap[o.mLen-2], 8)
	}
	return bw.flush()
}

func wrapAceHeader(body []byte) []byte {
	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, aceCRC16(body))
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(body)))
	out.Write(body)
	return out.Bytes()
}

func buildMainHeader(flags uint16) []byte {
	var body bytes.Buffer
	body.WriteByte(hdrTypeMain)
	_ = binary.Write(&body, binary.LittleEndian, flags)
	body.Write(aceMagic)
	body.WriteByte(20) // eversion 2.0
	body.WriteByte(20) // cversion 2.0
	body.WriteByte(2)  // Win32
	body.WriteByte(0)  // volume 0
	_ = binary.Write(&body, binary.LittleEndian, uint32(0x28416000))
	body.Write(make([]byte, 8)) // reserved1
	body.WriteByte(0)           // advert len 0
	return wrapAceHeader(body.Bytes())
}

func buildFileHeader(name string, compType byte, orig, packed []byte) []byte {
	var body bytes.Buffer
	body.WriteByte(hdrTypeFile32)
	_ = binary.Write(&body, binary.LittleEndian, uint16(flagAddSize))
	_ = binary.Write(&body, binary.LittleEndian, uint32(len(packed)))
	_ = binary.Write(&body, binary.LittleEndian, uint32(len(orig)))
	_ = binary.Write(&body, binary.LittleEndian, uint32(0x28416000))
	_ = binary.Write(&body, binary.LittleEndian, uint32(0x20)) // ATTR_ARCHIVE
	_ = binary.Write(&body, binary.LittleEndian, aceCRC32(orig))
	body.WriteByte(compType)
	body.WriteByte(3) // normal quality
	_ = binary.Write(&body, binary.LittleEndian, uint16(5)) // params: dicBits = 15 (32 KiB)
	_ = binary.Write(&body, binary.LittleEndian, uint16(0)) // reserved1
	_ = binary.Write(&body, binary.LittleEndian, uint16(len(name)))
	body.WriteString(name)
	out := wrapAceHeader(body.Bytes())
	return append(out, packed...)
}

func TestAceCRCAndSanitize(t *testing.T) {
	if got := aceCRC32([]byte("123456789")); got != 873187033 {
		t.Fatalf("aceCRC32 = %d, want 873187033", got)
	}
	if got := aceCRC16([]byte("123456789")); got != 50905 {
		t.Fatalf("aceCRC16 = %d, want 50905", got)
	}
	// CVE-2018-20250 crafted ACE path must preserve traversal tokens so SafeSink rejects it.
	rawName := sanitizeAceName([]byte(`c:\c:\CVE-2018-20250\..\..\p.lnk`))
	if _, err := extract.SanitizePath(t.TempDir(), rawName, false); !errors.Is(err, extract.ErrPathTraversal) {
		t.Fatalf("expected SafeSink to reject crafted ACE path %q with ErrPathTraversal, got %v", rawName, err)
	}
}

func TestAceV1V2StoreLZ77BlockedAndEXE(t *testing.T) {
	storeData := []byte("WinACE stored file payload!")
	lz77Data := bytes.Repeat([]byte("ACE1LZ77"), 10)
	exeData := []byte{
		0x90, 0x90, 0xE8, 0x10, 0x00, 0x00, 0x00, 0x90,
		0x90, 0x90, 0xE8, 0x10, 0x00, 0x00, 0x00, 0x90,
		0x55, 0x89, 0xE5, 0xC3, 0x90, 0x90, 0x90, 0x90,
	}

	lz77Packed := encodeTestAceLZ77(lz77Data, false, false)
	exePacked := encodeTestAceLZ77(exeData, true, true)

	var arc bytes.Buffer
	arc.Write(buildMainHeader(flagV20Format))
	arc.Write(buildFileHeader("store.txt", compStored, storeData, storeData))
	arc.Write(buildFileHeader("sub\\lz77.bin", compLZ77, lz77Data, lz77Packed))
	arc.Write(buildFileHeader("prog.exe", compBlocked, exeData, exePacked))
	raw := arc.Bytes()

	f := &Format{}
	pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "ACE 2.0" {
		t.Fatalf("Probe = %+v, want Exact / ACE 2.0", pr)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if !bytes.Equal(sink.Files["store.txt"], storeData) {
		t.Fatalf("store.txt mismatch")
	}
	if !bytes.Equal(sink.Files["sub/lz77.bin"], lz77Data) {
		t.Fatalf("sub/lz77.bin mismatch")
	}
	if !bytes.Equal(sink.Files["prog.exe"], exeData) {
		t.Fatalf("prog.exe mismatch: got %x, want %x", sink.Files["prog.exe"], exeData)
	}
	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil || len(entries) != 3 {
		t.Fatalf("List = (%d, %v), want 3", len(entries), err)
	}

	// Verify SFX stub scanning works too.
	sfxStub := make([]byte, 512)
	sfxStub[0], sfxStub[1] = 'M', 'Z'
	sfx := append(sfxStub, raw...)
	prSFX := f.Probe(bytes.NewReader(sfx), int64(len(sfx)))
	if prSFX.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(SFX) = %+v, want Exact", prSFX)
	}
}

func writeUniformTreeWithMax(bw *aceBitWriter, numSyms, width, maxWidth int) map[int]uint32 {
	bw.writeBits(uint32(numSyms-1), 9)
	bw.writeBits(uint32(width-1), 4)
	bw.writeBits(2, 4)
	bw.writeBits(1, 3)
	bw.writeBits(1, 3)
	bw.writeBits(0, 3)
	bw.writeBits(0, 1)
	for i := 1; i < numSyms; i++ {
		bw.writeBits(1, 1)
	}
	widths := make([]int, numSyms)
	for i := range widths {
		widths[i] = width
	}
	tree, err := makeHuffTree(widths, maxWidth)
	if err != nil {
		panic(err)
	}
	symToCode := make(map[int]uint32, numSyms)
	shift := uint(maxWidth - width)
	for code := 0; code < len(tree.codes); code += 1 << shift {
		symToCode[tree.codes[code]] = uint32(code) >> shift
	}
	return symToCode
}

func writeGolombRice(bw *aceBitWriter, val, rBits int, signed bool) {
	u := val
	if signed {
		if val < 0 {
			u = ((-val - 1) << 1) | 1
		} else {
			u = val << 1
		}
	}
	if rBits > 0 {
		bw.writeBits(uint32(u&((1<<uint(rBits))-1)), rBits)
	}
	q := u >> uint(rBits)
	for i := 0; i < q; i++ {
		bw.writeBits(1, 1)
	}
	bw.writeBits(0, 1)
}

func TestAceDeltaSoundPicSolidAndDistHist(t *testing.T) {
	// 1. Solid archive: file1 stored ("SOLID-DICT-PAYLOAD!"), file2 LZ77 back-referencing file1
	//    AND exercising DistHist.retrieve (symbol 256).
	f1Data := []byte("SOLID-DICT-PAYLOAD!")
	var bwSolid aceBitWriter
	mMap := writeUniformTree(&bwSolid, 284, 9)
	lMap := writeUniformTree(&bwSolid, 255, 8)
	// Emit 2 matches referencing f1Data ("SOLID-DICT" at dist 19, then same dist via DistHist sym 256!)
	bwSolid.writeBits(2, 15) // 2 symbols
	// Match 1: dist = 19 (copyDist = 18 => bits=5, 16+2=18 => sym 265, extra 2 in 4 bits), len=10 => lenSym=8
	bwSolid.writeBits(mMap[265], 9)
	bwSolid.writeBits(2, 4)
	bwSolid.writeBits(lMap[8], 8)
	// Match 2: DistHist retrieve(0) (sym 256) => copyDist=18 => dist=19, len=9 => lenSym=7 ("-PAYLOAD!")
	// Wait: after appending 10 bytes ("SOLID-DICT"), "-PAYLOAD!" is at dist 19 again!
	bwSolid.writeBits(mMap[256], 9)
	bwSolid.writeBits(lMap[7], 8)
	f2Want := []byte("SOLID-DICT-PAYLOAD!")

	// 2. ACE 2.0 Blocked MODE_LZ77_DELTA (2 planes, 8 bytes -> [10,20,11,22,12,24,13,26])
	deltaWant := []byte{10, 20, 11, 22, 12, 24, 13, 26}
	// Plane 0: 10,11,12,13; Plane 1: 20,22,24,26 => interleaved=[10,11,12,13,20,22,24,26]
	// Running diff: [10, 1, 1, 1, 7, 2, 2, 2]
	deltaEncoded := []byte{10, 1, 1, 1, 7, 2, 2, 2}
	var bwDelta aceBitWriter
	dm := writeUniformTree(&bwDelta, 284, 9)
	_ = writeUniformTree(&bwDelta, 255, 8)
	bwDelta.writeBits(uint32(1+len(deltaEncoded)), 15)
	bwDelta.writeBits(dm[lzTypeCode], 9)
	bwDelta.writeBits(modeLZ77Delta, 8)
	bwDelta.writeBits(2, 8)  // deltaDist = 2 planes
	bwDelta.writeBits(8, 17) // deltaLen = 8 bytes
	for _, b := range deltaEncoded {
		bwDelta.writeBits(dm[int(b)], 9)
	}

	// 3. ACE 2.0 Blocked MODE_SOUND_8 (mono 8-bit sound, 40 bytes -> exercises predictor + 32-byte adjust)
	soundWant := make([]byte, 40)
	for i := range soundWant {
		soundWant[i] = byte(i * 3)
	}
	var bwSound aceBitWriter
	sm := writeUniformTree(&bwSound, 284, 9)
	_ = writeUniformTree(&bwSound, 255, 8)
	bwSound.writeBits(1, 15)
	bwSound.writeBits(sm[lzTypeCode], 9)
	bwSound.writeBits(modeSound8, 8)
	// Sound block: 3 Huffman trees (maxWidth=10, numCodes=289 -> width 9) + 15-bit sym count.
	sMaps := [3]map[int]uint32{}
	for k := 0; k < 3; k++ {
		sMaps[k] = writeUniformTreeWithMax(&bwSound, soundNumCodes, 9, soundMaxWidth)
	}
	bwSound.writeBits(uint32(len(soundWant)), 15)
	// Mirror soundChannel state to compute exact residual symbols for soundWant!
	var sim soundChannel
	for _, target := range soundWant {
		pred := sim.rarPredict()
		diff := byte(int(target) - pred)
		// Reverse mapping of (val&1 ? 255-(val>>1) : val>>1):
		var rawVal int
		if diff < 128 {
			rawVal = int(diff) << 1
		} else {
			rawVal = ((255 - int(diff)) << 1) | 1
		}
		model := sim.adaptModelUse
		bwSound.writeBits(sMaps[model][soundRunLenCodes+rawVal], 9)
		sim.adaptModelCnt = ((sim.adaptModelCnt * 7) >> 3) + rawVal
		if sim.adaptModelCnt > 40 {
			sim.adaptModelUse = 1
		} else {
			sim.adaptModelUse = 0
		}
		sim.rarAdjust(int(int8(target)))
	}

	// 4. ACE 2.0 Blocked MODE_PIC (width=6, planes=2, 2 rows = 12 bytes, PixelDecoder0 + PixelDecoder1)
	picWant := []byte{10, 15, 12, 18, 14, 20, 11, 17, 13, 19, 15, 21}
	var bwPic aceBitWriter
	pm := writeUniformTree(&bwPic, 284, 9)
	_ = writeUniformTree(&bwPic, 255, 8)
	bwPic.writeBits(1, 15)
	bwPic.writeBits(pm[lzTypeCode], 9)
	bwPic.writeBits(modePic, 8)
	writeGolombRice(&bwPic, 6, 12, false) // width = 6
	writeGolombRice(&bwPic, 2, 2, false)  // planes = 2
	// Mirror picDecoder state for 2 rows to generate exact Golomb-Rice residuals!
	m0, m1 := newPicErrModel(), newPicErrModel()
	prevRow := make([]byte, 8)
	for rIdx := 0; rIdx < 2; rIdx++ {
		bwPic.writeBits(1, 1) // row present
		targetRow := picWant[rIdx*6 : (rIdx+1)*6]
		row := make([]byte, 8)
		atPrev := func(i int) int {
			if i < 0 {
				i += len(prevRow)
			}
			return int(prevRow[i])
		}
		for plane := 0; plane < 2; plane++ {
			var model *picErrModel
			var pd pixelDecoder
			if plane == 0 {
				model = m0
				pd = newPixelDecoder(0)
			} else {
				model = m1
				bwPic.writeBits(1, 2) // PixelDecoder1
				pd = newPixelDecoder(1)
			}
			pd.updateD(atPrev(plane), atPrev(plane-1))
			for col := plane; col < 6; col += 2 {
				pd.shift()
				pd.updateD(atPrev(col+2), atPrev(col+1))
				ctx := &model[pd.contextIdx()]
				ctx.usedCounter++
				r := ctx.averageCounter / ctx.usedCounter
				pred := pd.predict(ctx.predictorNumber)
				// Desired pd.x so produce(row[col-1]) == targetRow[col]
				var wantX byte
				if plane == 0 {
					wantX = targetRow[col]
				} else {
					wantX = byte(int(targetRow[col]) - int(row[col-1]) + 128)
				}
				eps := int(int8(int(wantX) - pred))
				writeGolombRice(&bwPic, eps, bits.Len(uint(r)), true)
				pd.x = int(wantX)
				ctx.averageCounter += absInt(eps)
				if ctx.usedCounter == 128 {
					ctx.usedCounter >>= 1
					ctx.averageCounter >>= 1
				}
				best := 0
				scale := false
				for i := 0; i < 4; i++ {
					diff := (pd.x - pd.predict(i)) & 0xFF
					ctx.errorCounters[i] += picDifBitWidth[diff]
					if ctx.errorCounters[i] < ctx.errorCounters[best] {
						best = i
					}
					if ctx.errorCounters[i] > 0x7F {
						scale = true
					}
				}
				ctx.predictorNumber = best
				if scale {
					for i := 0; i < 4; i++ {
						ctx.errorCounters[i] >>= 1
					}
				}
				refX := 0
				if col > 0 {
					refX = int(row[col-1])
				}
				row[col] = pd.produce(refX)
			}
		}
		prevRow = row
	}

	var arc bytes.Buffer
	arc.Write(buildMainHeader(flagV20Format | flagSolid))
	arc.Write(buildFileHeader("f1.txt", compStored, f1Data, f1Data))
	arc.Write(buildFileHeader("f2.txt", compLZ77, f2Want, bwSolid.flush()))
	arc.Write(buildFileHeader("delta.bin", compBlocked, deltaWant, bwDelta.flush()))
	arc.Write(buildFileHeader("sound.pcm", compBlocked, soundWant, bwSound.flush()))
	arc.Write(buildFileHeader("img.raw", compBlocked, picWant, bwPic.flush()))

	raw := arc.Bytes()
	f := &Format{}
	pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "ACE 2.0 (solid)" {
		t.Fatalf("Probe = %+v, want Exact / ACE 2.0 (solid)", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract solid/delta/sound/pic error: %v", err)
	}
	if !bytes.Equal(sink.Files["f2.txt"], f2Want) {
		t.Fatalf("solid f2.txt = %q, want %q", sink.Files["f2.txt"], f2Want)
	}
	if !bytes.Equal(sink.Files["delta.bin"], deltaWant) {
		t.Fatalf("delta.bin = %v, want %v", sink.Files["delta.bin"], deltaWant)
	}
	if !bytes.Equal(sink.Files["sound.pcm"], soundWant) {
		t.Fatalf("sound.pcm mismatch")
	}
	if !bytes.Equal(sink.Files["img.raw"], picWant) {
		t.Fatalf("img.raw = %v, want %v", sink.Files["img.raw"], picWant)
	}
}
