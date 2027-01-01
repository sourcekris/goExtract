package semone

import (
	"bytes"
	"encoding/binary"
	"math/bits"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

type semBitWriter struct {
	buf  bytes.Buffer
	cur  byte
	bits int
}

func (w *semBitWriter) writeBit(b int) {
	w.cur = (w.cur << 1) | byte(b&1)
	w.bits++
	if w.bits == 8 {
		w.buf.WriteByte(w.cur)
		w.cur = 0
		w.bits = 0
	}
}

func (w *semBitWriter) writeBits(v, n int) {
	for i := n - 1; i >= 0; i-- {
		w.writeBit((v >> uint(i)) & 1)
	}
}

func (w *semBitWriter) flush() []byte {
	if w.bits > 0 {
		w.cur <<= uint(8 - w.bits)
		w.buf.WriteByte(w.cur)
		w.cur = 0
		w.bits = 0
	}
	return w.buf.Bytes()
}

func buildArchive(name string, method uint16, orig, comp []byte) []byte {
	var hdr [headerSize]byte
	copy(hdr[0:3], magic)
	binary.LittleEndian.PutUint16(hdr[3:5], 10602) // v0.6b02
	icrc := semCRC32(orig)
	ecrc := semCRC32(comp)
	binary.LittleEndian.PutUint32(hdr[6:10], icrc)
	binary.LittleEndian.PutUint32(hdr[10:14], ecrc)
	binary.LittleEndian.PutUint16(hdr[14:16], method)
	binary.LittleEndian.PutUint16(hdr[16:18], 0)
	binary.LittleEndian.PutUint32(hdr[18:22], uint32(len(comp)))
	binary.LittleEndian.PutUint32(hdr[22:26], uint32(len(orig)))
	dosdt := uint32(0x58C5722A)
	binary.LittleEndian.PutUint32(hdr[26:30], dosdt)
	hdr[30] = 0x20
	for i := 31; i < 43; i++ {
		hdr[i] = ' '
	}
	copy(hdr[31:43], name)
	hdr[5] = calcHeaderChecksum(icrc, ecrc, method, 0, uint32(len(comp)), uint32(len(orig)), dosdt, 0x20, hdr[31:43])
	return append(hdr[:], comp...)
}

// buildEncodeMap extracts (code, length) for every symbol in a built semHuffTree.
func buildEncodeMap(t *semHuffTree) (code []uint32, clen []int) {
	code = make([]uint32, t.n)
	clen = make([]int, t.n)
	var walk func(idx int, c uint32, d int)
	walk = func(idx int, c uint32, d int) {
		if t.nodes[idx].child[0] == leafSentinel {
			code[t.nodes[idx].sym] = c
			clen[t.nodes[idx].sym] = d
			return
		}
		walk(t.nodes[idx].child[0], c<<1, d+1)
		walk(t.nodes[idx].child[1], (c<<1)|1, d+1)
	}
	walk(t.root, 0, 0)
	return code, clen
}

func writeSparseTree(bw *semBitWriter, lens []int) {
	bw.writeBit(0) // not preset
	bw.writeBit(0) // sparse
	bitW := bits.Len(uint(len(lens) - 1))
	maxL := 0
	for _, l := range lens {
		if l > maxL {
			maxL = l
		}
	}
	bw.writeBits(maxL, bitW)
	for l := 1; l <= maxL; l++ {
		var syms []int
		for s, ln := range lens {
			if ln == l {
				syms = append(syms, s)
			}
		}
		if len(syms) == 0 {
			bw.writeBit(0)
			continue
		}
		bw.writeBit(1)
		cntBits := bitW
		if l < bitW {
			cntBits = l
		}
		bw.writeBits(len(syms)-1, cntBits)
		prev := -1
		for _, s := range syms {
			diff := s - prev
			prev = s
			switch {
			case diff <= 2:
				bw.writeBits(0, 2)
				bw.writeBits(diff-1, 1)
			case diff <= 10:
				bw.writeBits(1, 2)
				bw.writeBits(diff-3, 3)
			case diff <= 42:
				bw.writeBits(2, 2)
				bw.writeBits(diff-11, 5)
			default:
				bw.writeBits(3, 2)
				bw.writeBits(diff-43, 8)
			}
		}
	}
}

func encodeArith(data []byte) []byte {
	var bw semBitWriter
	var low uint16 = 0
	var high uint16 = 0xFFFF
	underflow := 0

	var freq [arithSyms]uint16
	for i := range freq {
		freq[i] = 1
	}
	var total uint32 = arithSyms

	emitSym := func(sym int) {
		var cum uint32
		for i := 0; i < sym; i++ {
			cum += uint32(freq[i])
		}
		lowC := cum
		highC := cum + uint32(freq[sym])
		oldTot := total

		freq[sym]++
		total++
		if total > arithMaxTot {
			var nt uint32
			for i := 0; i < arithSyms; i++ {
				f := freq[i] >> 1
				if f == 0 {
					f = 1
				}
				freq[i] = f
				nt += uint32(f)
			}
			total = nt
		}

		rng := uint32(high-low) + 1
		high = low + uint16((rng*highC)/oldTot-1)
		low = low + uint16((rng*lowC)/oldTot)
		for {
			if (low^high)&0x8000 == 0 {
				bit := int(low >> 15)
				bw.writeBit(bit)
				for underflow > 0 {
					bw.writeBit(bit ^ 1)
					underflow--
				}
				low <<= 1
				high = (high << 1) | 1
			} else if (low&0x4000) != 0 && (high&0x4000) == 0 {
				underflow++
				low = (low << 1) & 0x7FFF
				high = (high << 1) | 0x8001
			} else {
				break
			}
		}
	}

	for _, b := range data {
		emitSym(int(b))
	}
	emitSym(arithEOF)

	// Flush arithmetic encoder (0x290f)
	underflow++
	bit := int((low >> 14) & 1)
	bw.writeBit(bit)
	for underflow > 0 {
		bw.writeBit(bit ^ 1)
		underflow--
	}
	bw.writeBits(0, 16)
	return bw.flush()
}

func TestSEMONEStoreAndHuffAndArith(t *testing.T) {
	f := New()

	// 1. Store (method 1)
	plain := []byte("SEMONE Store Test 12345!\n")
	arc1 := buildArchive("STORE.TXT", methodStore, plain, plain)
	sink1 := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(arc1), int64(len(arc1)), sink1, format.ExtractOptions{}); err != nil {
		t.Fatalf("Store Extract error: %v", err)
	}
	if !bytes.Equal(sink1.Files["STORE.TXT"], plain) {
		t.Fatalf("Store mismatch")
	}

	// 2. Method 2 (Static Huffman -mf) using sparse tree encoding
	huffPlain := []byte("AABBBCCCCABAC")
	lens := make([]int, mainSyms)
	lens['A'] = 2
	lens['B'] = 2
	lens['C'] = 2
	lens[256] = 2 // EOF
	tree := newSemHuffTree(mainSyms)
	if err := tree.buildFromLengths(lens); err != nil {
		t.Fatal(err)
	}
	codes, clens := buildEncodeMap(tree)
	var bw semBitWriter
	writeSparseTree(&bw, lens)
	for _, b := range huffPlain {
		bw.writeBits(int(codes[b]), clens[b])
	}
	bw.writeBits(int(codes[256]), clens[256])
	arc2 := buildArchive("HUFF.TXT", methodHuff, huffPlain, bw.flush())
	sink2 := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(arc2), int64(len(arc2)), sink2, format.ExtractOptions{}); err != nil {
		t.Fatalf("Huff Extract error: %v", err)
	}
	if !bytes.Equal(sink2.Files["HUFF.TXT"], huffPlain) {
		t.Fatalf("Huff mismatch: got %q, want %q", sink2.Files["HUFF.TXT"], huffPlain)
	}

	// 3. Method 8 (Order-0 Adaptive Arithmetic -mn), >9000 bytes to exercise rescaling past 8192!
	arithPlain := bytes.Repeat([]byte("The quick brown fox jumps over the lazy dog! 0123456789\n"), 180)
	comp8 := encodeArith(arithPlain)
	arc8 := buildArchive("ARITH.TXT", methodArith, arithPlain, comp8)
	sink8 := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(arc8), int64(len(arc8)), sink8, format.ExtractOptions{}); err != nil {
		t.Fatalf("Arith Extract error: %v", err)
	}
	if !bytes.Equal(sink8.Files["ARITH.TXT"], arithPlain) {
		t.Fatalf("Arith mismatch (got %d bytes, want %d)", len(sink8.Files["ARITH.TXT"]), len(arithPlain))
	}
}

func TestSEMONELZBAHAndMMFilters(t *testing.T) {
	// Exercise LZBAH (method 3) + preset tree switch + normal match + recent pos +
	// recent dist + repeat last + RLE run + mid-stream switch to MM3 (3-channel BMP RGB)!
	mainTree := newSemHuffTree(mainSyms)
	_ = mainTree.buildFromUniformWeights()
	lenTree := newSemHuffTree(lenSyms)
	_ = lenTree.buildFromUniformWeights()
	rleTree := newSemHuffTree(rleSyms)
	_ = rleTree.buildFromUniformWeights()

	mCode, mLen := buildEncodeMap(mainTree)
	lCode, lLen := buildEncodeMap(lenTree)
	rCode, rLen := buildEncodeMap(rleTree)

	var bw semBitWriter
	var want bytes.Buffer

	emitMain := func(sym int) { bw.writeBits(int(mCode[sym]), mLen[sym]) }
	emitLen := func(slot int) { bw.writeBits(int(lCode[slot]), lLen[slot]) }
	emitRLE := func(b byte) { bw.writeBits(int(rCode[b]), rLen[b]) }

	// 1. Literals "ABCD"
	for _, b := range []byte("ABCD") {
		emitMain(int(b))
		want.WriteByte(b)
	}
	// 2. Normal match: dist=4 (slot 1: distBase[1]=1, extra=0 -> 1+3=4), len=8 (slot 5 -> 5+3=8)
	//    Copies "ABCDABCD" (posHist gets 4, distHist gets 4, lastPos=4, lastLen=8).
	emitMain(0x100 + 1)
	emitLen(5)
	want.WriteString("ABCDABCD")

	// 3. Repeat last match (sym 0x126): copies 8 bytes from pos 4 ("ABCDABCD")!
	emitMain(0x126)
	want.WriteString("ABCDABCD")

	// 4. Recent dist slot 0 (sym 0x122 -> dist=8 from step 3), len=6 (slot 3 -> 3+3=6): "ABCDAB"
	emitMain(0x122)
	emitLen(3)
	want.WriteString("ABCDAB")

	// 5. Recent pos slot 1 (sym 0x11F -> pos=12), len=4 (slot 1 -> 1+3=4): "ABCD"
	emitMain(0x11F)
	emitLen(1)
	want.WriteString("ABCD")

	// 6. RLE run (sym 0x127): byte='!', len=10 (slot 7 -> lenBase[7]=7, ex=0, +3=10)
	emitMain(0x127)
	emitRLE('!')
	emitLen(7)
	want.Write(bytes.Repeat([]byte{'!'}, 10))

	// 7. Block update cmd=1: switch mainTree to preset 25 and lenTree to preset 10!
	emitMain(0x128)
	bw.writeBits(1, 2)  // cmd=1
	bw.writeBits(12, 5) // distSplit=12
	bw.writeBit(1)      // update mainTree -> preset 25
	bw.writeBit(1)      // preset
	bw.writeBits(25, 8)
	bw.writeBit(1) // update lenTree -> preset 10
	bw.writeBit(1) // preset
	bw.writeBits(10, 8)
	bw.writeBit(0) // keep rleTree

	p25, _ := applyPreset(25, mainTree.prevLens, mainSyms)
	_ = mainTree.buildFromLengths(p25)
	mCode, mLen = buildEncodeMap(mainTree)
	p10, _ := applyPreset(10, lenTree.prevLens, lenSyms)
	_ = lenTree.buildFromLengths(p10)
	lCode, lLen = buildEncodeMap(lenTree)

	// 8. Mid-stream switch (cmd=2) to MM3 (method 6, 3-channel RGB)!
	emitMain(0x128)
	bw.writeBits(2, 2)
	bw.writeBits(methodMM3, 16)

	// Encode 9 RGB bytes (3 pixels) through MM3 encoder (0x4c1f):
	rgb := []byte{10, 20, 30, 12, 22, 32, 12, 22, 32}
	var chPrev [4]byte
	var prev byte
	ch := 0
	for _, b := range rgb {
		d1 := b - chPrev[ch]
		chPrev[ch] = b
		d2 := d1 - prev
		prev = d1
		ch = (ch + 1) % 3
		emitMain(int(d2))
		want.WriteByte(b)
	}

	// 9. EOF (sym 0x128, cmd=0)
	emitMain(0x128)
	bw.writeBits(0, 2)

	wantBytes := want.Bytes()
	arc := buildArchive("LZBAH.BIN", methodLZBAH, wantBytes, bw.flush())

	f := New()
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(arc), int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("LZBAH+MM3 Extract error: %v", err)
	}
	if !bytes.Equal(sink.Files["LZBAH.BIN"], wantBytes) {
		t.Fatalf("LZBAH+MM3 mismatch:\ngot  %x\nwant %x", sink.Files["LZBAH.BIN"], wantBytes)
	}
}

func TestSEMONERealSembianceSampleAndErrors(t *testing.T) {
	f := New()

	// Truncation fuzz on valid archive must never panic.
	plain := []byte("hello")
	arc := buildArchive("A.TXT", methodStore, plain, plain)
	for n := 0; n < len(arc); n++ {
		sub := arc[:n]
		_ = f.Probe(bytes.NewReader(sub), int64(n))
		_, _ = f.List(bytes.NewReader(sub), int64(n), format.ExtractOptions{})
		_ = f.Extract(bytes.NewReader(sub), int64(n), testutil.NewMemorySink(), format.ExtractOptions{})
	}

	// Real Sembiance sample HELLO.ONE
	p := filepath.Join("..", "..", "corpus", "sembiance", "files", "semone", "HELLO.ONE")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Skipf("Sembiance SEMONE sample not present: %v", err)
	}
	r := bytes.NewReader(raw)
	if pr := f.Probe(r, int64(len(raw))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(HELLO.ONE) = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(HELLO.ONE) error: %v", err)
	}
	if got := string(sink.Files["HELLO.TXT"]); got != "Dexvert Test!\n" {
		t.Fatalf("HELLO.TXT = %q, want %q", got, "Dexvert Test!\n")
	}
}
