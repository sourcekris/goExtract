package ace

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"

	"github.com/sourcekris/goExtract/pkg/format"
)

type memSink struct {
	files map[string][]byte
}

func (m *memSink) WriteEntry(e format.Entry, r io.Reader) error {
	if e.IsDir {
		return nil
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.files[e.Name] = b
	return nil
}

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
	if got := sanitizeAceName([]byte(`c:\c:\CVE-2018-20250\..\..\p.lnk`)); got != "CVE-2018-20250/p.lnk" {
		t.Fatalf("sanitizeAceName = %q", got)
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

	sink := &memSink{files: map[string][]byte{}}
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if !bytes.Equal(sink.files["store.txt"], storeData) {
		t.Fatalf("store.txt mismatch")
	}
	if !bytes.Equal(sink.files["sub/lz77.bin"], lz77Data) {
		t.Fatalf("sub/lz77.bin mismatch")
	}
	if !bytes.Equal(sink.files["prog.exe"], exeData) {
		t.Fatalf("prog.exe mismatch: got %x, want %x", sink.files["prog.exe"], exeData)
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
