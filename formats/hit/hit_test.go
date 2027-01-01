package hit

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

type hitBitWriter struct {
	buf  bytes.Buffer
	word uint16
	bits int
}

func (w *hitBitWriter) writeBits(val uint32, n int) {
	for i := n - 1; i >= 0; i-- {
		w.word = (w.word << 1) | uint16((val>>uint(i))&1)
		w.bits++
		if w.bits == 16 {
			_ = binary.Write(&w.buf, binary.LittleEndian, w.word)
			w.word = 0
			w.bits = 0
		}
	}
}

func (w *hitBitWriter) flush() []byte {
	if w.bits > 0 {
		w.word <<= uint(16 - w.bits)
		_ = binary.Write(&w.buf, binary.LittleEndian, w.word)
		w.word = 0
		w.bits = 0
	}
	// HIT encoder writes 16 trailing zero bits on close.
	_ = binary.Write(&w.buf, binary.LittleEndian, uint16(0))
	return w.buf.Bytes()
}

func buildMemberHeader(name string, flags, minMatch byte, compSize, origSize uint32, crc32v uint32, crc16v uint16) []byte {
	hdrLen := 25 + len(name)
	hdr := make([]byte, hdrLen)
	binary.LittleEndian.PutUint16(hdr[0:2], uint16(hdrLen))
	hdr[3] = flags
	hdr[4] = minMatch
	binary.LittleEndian.PutUint32(hdr[5:9], compSize)
	binary.LittleEndian.PutUint32(hdr[9:13], origSize)
	binary.LittleEndian.PutUint16(hdr[13:15], 0x6BAA) // DOS time
	binary.LittleEndian.PutUint16(hdr[15:17], 0x58CA) // DOS date
	binary.LittleEndian.PutUint16(hdr[17:19], 0x0020) // Archive attr
	hdr[19] = 4                                       // HIT 2.x version
	if flags&flagCRC32 != 0 {
		binary.LittleEndian.PutUint32(hdr[20:24], crc32v)
	} else {
		binary.LittleEndian.PutUint16(hdr[22:24], crc16v)
	}
	hdr[24] = byte(len(name))
	copy(hdr[25:], name)
	hdr[2] = headerChecksum(hdr)
	return hdr
}

func findSlot(val int, base []int, extra []int) (int, int) {
	for i := len(base) - 1; i >= 0; i-- {
		if val >= base[i] {
			return i, val - base[i]
		}
	}
	return 0, 0
}

type lzToken struct {
	isMatch bool
	lit     byte
	length  int
	dist    int
}

func encodeFixedLZTest(tokens []lzToken, minMatch int) []byte {
	var bw hitBitWriter
	for _, tok := range tokens {
		if !tok.isMatch {
			bw.writeBits(1, 1)
			bw.writeBits(uint32(tok.lit), 8)
		} else {
			bw.writeBits(0, 1)
			lv := tok.length - minMatch - 1
			ls, lex := findSlot(lv, lenBase[:], lenExtra[:])
			bw.writeBits(uint32(ls), 5)
			if lenExtra[ls] > 0 {
				bw.writeBits(uint32(lex), lenExtra[ls])
			}
			dv := tok.dist - 1
			ds, dex := findSlot(dv, distBase[:], distExtra[:])
			bw.writeBits(uint32(ds), 6)
			if distExtra[ds] > 0 {
				bw.writeBits(uint32(dex), distExtra[ds])
			}
		}
	}
	return bw.flush()
}

func buildCanonicalCodes(lens []byte) ([]uint16, []byte) {
	codes := make([]uint16, len(lens))
	active, minLen, maxLen := 0, 255, 0
	for _, ln := range lens {
		if ln > 0 {
			active++
			if int(ln) < minLen {
				minLen = int(ln)
			}
			if int(ln) > maxLen {
				maxLen = int(ln)
			}
		}
	}
	if active == 0 {
		return codes, lens
	}
	if active < 2 {
		minLen, maxLen = 1, 1
	}
	nextCode := uint16(0xFFFF)
	for l := minLen; l <= maxLen; l++ {
		step := uint16(1) << uint(16-l)
		mask := uint16(0xFFFF) << uint(16-l)
		for s, ln := range lens {
			if int(ln) == l {
				codes[s] = nextCode & mask
				nextCode -= step
			}
		}
	}
	return codes, lens
}

func writeHuffCode(bw *hitBitWriter, codes []uint16, lens []byte, sym int) {
	ln := int(lens[sym])
	bw.writeBits(uint32(codes[sym]>>(16-ln)), ln)
}

func writeBlockTreesTest(bw *hitBitWriter, litLens []byte, distLens []byte, shortWidth bool) {
	var all [numAllLens]byte
	copy(all[:numLitSyms], litLens)
	for i := 0; i < numDistSyms; i++ {
		if distLens[i] > 0 {
			all[numLitSyms+i] = distLens[i] + 2
		}
	}

	// Build a fixed 5-bit/4-bit code-length tree covering symbols 0..16:
	// Use 4-bit length for symbols 0..15 (16 codes of length 4 would fill space,
	// so give sym 0..13 & 15 & 16 length 4? We have 17 symbols -> 15 at len 4, 2 at len 5!).
	// That exercises both RLE codes (14, 15, 16) and non-trivial code-length decoding.
	var clLens [17]byte
	for i := 0; i < 15; i++ {
		clLens[i] = 4
	}
	clLens[15] = 5
	clLens[16] = 5
	if shortWidth {
		// Make sure max clLen <= 7 (fits in 3 bits).
		clLens[15] = 5
		clLens[16] = 5
	}
	clCodes, _ := buildCanonicalCodes(clLens[:])

	// Emit all 17 code-length tree entries (clCount = 13 -> 13+3 = 16 -> 0..16).
	bw.writeBits(13, 4)
	if shortWidth {
		bw.writeBits(1, 1)
		for i := 0; i <= 16; i++ {
			bw.writeBits(uint32(clLens[clOrder[i]]), 3)
		}
	} else {
		bw.writeBits(0, 1)
		for i := 0; i <= 16; i++ {
			bw.writeBits(uint32(clLens[clOrder[i]]), 4)
		}
	}

	// RLE-encode all[0..351] using syms 0..13, 14 (repeat prev 3..6), 15 (zero 3..10), 16 (zero 11..138).
	var lastNZ byte = 0xFF
	for i := 0; i < numAllLens; {
		v := all[i]
		run := 1
		for i+run < numAllLens && all[i+run] == v {
			run++
			if v == 0 && run == 138 {
				break
			}
			if v != 0 && run == 6 {
				break
			}
		}
		if v == 0 {
			if run >= 11 {
				writeHuffCode(bw, clCodes, clLens[:], 16)
				bw.writeBits(uint32(run-11), 7)
				i += run
				continue
			}
			if run >= 3 {
				writeHuffCode(bw, clCodes, clLens[:], 15)
				bw.writeBits(uint32(run-3), 3)
				i += run
				continue
			}
			for k := 0; k < run; k++ {
				writeHuffCode(bw, clCodes, clLens[:], 0)
			}
			i += run
			continue
		}
		if v == lastNZ && run >= 3 && i+run < numAllLens {
			writeHuffCode(bw, clCodes, clLens[:], 14)
			bw.writeBits(uint32(run-3), 2)
			i += run
			continue
		}
		writeHuffCode(bw, clCodes, clLens[:], int(v))
		lastNZ = v
		i++
	}
}

func TestHITStoredAndSubdirsCRC16AndCRC32(t *testing.T) {
	data1 := []byte("Hello, World!\n")
	data2 := []byte("Subdirectory file payload with CRC-16/ARC check!")

	var arc bytes.Buffer
	arc.WriteString(magic)
	arc.Write(buildMemberHeader("HELLO.TXT", flagCRC32|modeStored, 0, uint32(len(data1)), uint32(len(data1)), crc32.ChecksumIEEE(data1), 0))
	arc.Write(data1)
	arc.Write(buildMemberHeader(`SUB\DIR\FILE2.BIN`, modeStored, 0, uint32(len(data2)), uint32(len(data2)), 0, crc16.ChecksumARC(data2)))
	arc.Write(data2)
	_ = binary.Write(&arc, binary.LittleEndian, uint16(0)) // optional terminator

	raw := arc.Bytes()
	f := New()
	r := bytes.NewReader(raw)
	if pr := f.Probe(r, int64(len(raw))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe() = %+v, want Exact", pr)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract() error: %v", err)
	}
	if string(sink.Files["HELLO.TXT"]) != string(data1) {
		t.Fatalf("HELLO.TXT mismatch: got %q", sink.Files["HELLO.TXT"])
	}
	if string(sink.Files["SUB/DIR/FILE2.BIN"]) != string(data2) {
		t.Fatalf("SUB/DIR/FILE2.BIN mismatch: got %q", sink.Files["SUB/DIR/FILE2.BIN"])
	}
}

func TestHITMode1FixedLZRoundTripAndWindowWrap(t *testing.T) {
	// Construct a >33 KiB payload with literals, overlapping RLE (dist=1), and long-distance matches.
	var want bytes.Buffer
	var tokens []lzToken

	// Seed 4 literals: "ABCD"
	for _, b := range []byte("ABCD") {
		tokens = append(tokens, lzToken{lit: b})
		want.WriteByte(b)
	}
	// Repeat "ABCD" x 10 via overlapping dist=4, len=40
	tokens = append(tokens, lzToken{isMatch: true, length: 40, dist: 4})
	for i := 0; i < 40; i++ {
		want.WriteByte("ABCD"[i%4])
	}
	// Fill past 32 KiB window boundary using dist=1 RLE chunks of 250 bytes
	tokens = append(tokens, lzToken{lit: 'Z'})
	want.WriteByte('Z')
	for c := 0; c < 135; c++ {
		tokens = append(tokens, lzToken{isMatch: true, length: 250, dist: 1})
		want.Write(bytes.Repeat([]byte{'Z'}, 250))
	}
	// Add a far match across the ring wraparound (dist = 30000, len = 10 -> all 'Z')
	tokens = append(tokens, lzToken{isMatch: true, length: 10, dist: 30000})
	want.Write(bytes.Repeat([]byte{'Z'}, 10))
	tokens = append(tokens, lzToken{lit: '!'})
	want.WriteByte('!')

	wantBytes := want.Bytes()
	for _, minMatch := range []byte{1, 2, 3} {
		comp := encodeFixedLZTest(tokens, int(minMatch))
		var arc bytes.Buffer
		arc.WriteString(magic)
		arc.Write(buildMemberHeader("WRAP.BIN", flagCRC32|modeFixedLZ, minMatch, uint32(len(comp)), uint32(len(wantBytes)), crc32.ChecksumIEEE(wantBytes), 0))
		arc.Write(comp)

		raw := arc.Bytes()
		f := New()
		sink := testutil.NewMemorySink()
		if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
			t.Fatalf("minMatch=%d Extract() error: %v", minMatch, err)
		}
		if !bytes.Equal(sink.Files["WRAP.BIN"], wantBytes) {
			t.Fatalf("minMatch=%d output mismatch (got len %d, want %d)", minMatch, len(sink.Files["WRAP.BIN"]), len(wantBytes))
		}
	}
}

func TestHITMode3HuffmanMultiBlockRoundTrip(t *testing.T) {
	// Block 1: literals 'A','B','C', match len=12 dist=3 ("ABCABCABCABC"), then EOB (287).
	// Block 2: single-symbol literal tree + match across blocks ("XYZ" + repeat 'Z' x 20 via dist=1).
	var want bytes.Buffer
	want.WriteString("ABC")
	want.WriteString("ABCABCABCABC")
	want.WriteString("XYZ")
	want.Write(bytes.Repeat([]byte{'Z'}, 20))
	wantBytes := want.Bytes()

	var bw hitBitWriter

	// Block 1 trees (4-bit code-length widths):
	// Active lit syms: 'A'(65)=2, 'B'(66)=2, 'C'(67)=3, 256+9(lenSlot=9 -> lenBase=10, extra 1 bit)=3?
	// Let's use 4 symbols with len 2, 2, 3, 4, 4 -> Kraft sum = 1/4 + 1/4 + 1/8 + 1/16 + 1/16? Wait:
	// Valid Kraft sum <= 1: 'A'=2, 'B'=2, 'C'=3, 256+8(base=8, extra=1 -> val 9, +minMatch(2)+1 = 12)=3, EOB(287)=2!
	// Sum = 1/4 + 1/4 + 1/8 + 1/8 + 1/4 = 1.0!
	// Active dist sym: slot 2 (distBase=2 -> dist=3, 0 extra bits) with length 1 (tests single-symbol tree!).
	litLens1 := make([]byte, numLitSyms)
	litLens1['A'] = 2
	litLens1['B'] = 2
	litLens1['C'] = 3
	litLens1[256+8] = 3
	litLens1[symEOB] = 2
	distLens1 := make([]byte, numDistSyms)
	distLens1[2] = 1

	writeBlockTreesTest(&bw, litLens1, distLens1, false)
	litCodes1, _ := buildCanonicalCodes(litLens1)
	distCodes1, _ := buildCanonicalCodes(distLens1)

	writeHuffCode(&bw, litCodes1, litLens1, 'A')
	writeHuffCode(&bw, litCodes1, litLens1, 'B')
	writeHuffCode(&bw, litCodes1, litLens1, 'C')
	// Match len=12 with minMatch=2 -> lv = 12 - 2 - 1 = 9 -> lenBase[8]=8, extra=1 (1 bit)
	writeHuffCode(&bw, litCodes1, litLens1, 256+8)
	bw.writeBits(1, 1)
	writeHuffCode(&bw, distCodes1, distLens1, 2) // dist=3
	// Emit EOB to switch to Block 2!
	writeHuffCode(&bw, litCodes1, litLens1, symEOB)

	// Block 2 trees (3-bit code-length widths, exercises repeat-previous RLE sym 14 too!):
	// Put 4 consecutive identical lengths at 'W','X','Y','Z' (len=3) + match slot 256+12 (lenBase=16, extra=2 -> val 17, len=20) len=3,
	// plus fill 'T','U','V' len=3 so 8 syms * 1/8 = 1.0!
	litLens2 := make([]byte, numLitSyms)
	for _, s := range []int{'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 256 + 12} {
		litLens2[s] = 3
	}
	distLens2 := make([]byte, numDistSyms)
	distLens2[0] = 1 // distBase[0]+1 = 1

	writeBlockTreesTest(&bw, litLens2, distLens2, true)
	litCodes2, _ := buildCanonicalCodes(litLens2)
	distCodes2, _ := buildCanonicalCodes(distLens2)

	writeHuffCode(&bw, litCodes2, litLens2, 'X')
	writeHuffCode(&bw, litCodes2, litLens2, 'Y')
	writeHuffCode(&bw, litCodes2, litLens2, 'Z')
	// Match len=20 with minMatch=2 -> lv = 17 -> lenBase[12]=16, extra=1 (2 bits)
	writeHuffCode(&bw, litCodes2, litLens2, 256+12)
	bw.writeBits(1, 2)
	writeHuffCode(&bw, distCodes2, distLens2, 0) // dist=1

	comp := bw.flush()

	var arc bytes.Buffer
	arc.WriteString(magic)
	arc.Write(buildMemberHeader("HUFF.TXT", flagCRC32|modeHuffmanLZ, 2, uint32(len(comp)), uint32(len(wantBytes)), crc32.ChecksumIEEE(wantBytes), 0))
	arc.Write(comp)

	raw := arc.Bytes()
	f := New()
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract() error: %v", err)
	}
	if !bytes.Equal(sink.Files["HUFF.TXT"], wantBytes) {
		t.Fatalf("HUFF.TXT mismatch:\ngot  %q\nwant %q", sink.Files["HUFF.TXT"], wantBytes)
	}
}

func TestHITErrorsAndProbeStrictness(t *testing.T) {
	f := New()

	// Random data starting with "UB" must NOT match Probe.
	noise := append([]byte("UB"), bytes.Repeat([]byte{0x41}, 128)...)
	if pr := f.Probe(bytes.NewReader(noise), int64(len(noise))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("Probe matched random UB noise: %+v", pr)
	}

	// Encrypted member is recognized by Probe but rejected cleanly on Extract.
	payload := []byte("secret")
	var enc bytes.Buffer
	enc.WriteString(magic)
	enc.Write(buildMemberHeader("ENC.TXT", flagEncrypted|flagCRC32|modeStored, 0, uint32(len(payload)), uint32(len(payload)), crc32.ChecksumIEEE(payload), 0))
	enc.Write(payload)
	encBytes := enc.Bytes()
	if pr := f.Probe(bytes.NewReader(encBytes), int64(len(encBytes))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe failed on encrypted HIT: %+v", pr)
	}
	if err := f.Extract(bytes.NewReader(encBytes), int64(len(encBytes)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected error extracting encrypted HIT member")
	}

	// Bad CRC must fail Extract.
	var badCRC bytes.Buffer
	badCRC.WriteString(magic)
	badCRC.Write(buildMemberHeader("BAD.TXT", flagCRC32|modeStored, 0, uint32(len(payload)), uint32(len(payload)), 0x12345678, 0))
	badCRC.Write(payload)
	if err := f.Extract(bytes.NewReader(badCRC.Bytes()), int64(badCRC.Len()), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected CRC mismatch error")
	}

	// Truncation fuzz: never panic.
	for n := 0; n < len(encBytes); n++ {
		sub := encBytes[:n]
		_ = f.Probe(bytes.NewReader(sub), int64(n))
		_, _ = f.List(bytes.NewReader(sub), int64(n), format.ExtractOptions{})
		_ = f.Extract(bytes.NewReader(sub), int64(n), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}

func TestHITRealSembianceSample(t *testing.T) {
	p := filepath.Join("..", "..", "corpus", "sembiance", "files", "hitArchive", "DEXVERT.HIT")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Skipf("Sembiance HIT sample not present: %v", err)
	}
	f := New()
	r := bytes.NewReader(raw)
	if pr := f.Probe(r, int64(len(raw))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(DEXVERT.HIT) = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(DEXVERT.HIT) error: %v", err)
	}
	if got := string(sink.Files["DEXVERT.TXT"]); got != "Hello, World!\n" {
		t.Fatalf("DEXVERT.TXT = %q, want %q", got, "Hello, World!\n")
	}
}
