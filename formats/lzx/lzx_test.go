package lzx

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

type lzxBitWriter struct {
	buf   uint64
	nbits uint
	raw   []byte
}

func (w *lzxBitWriter) writeBitsLSB(val uint32, n int) {
	w.buf |= uint64(val) << w.nbits
	w.nbits += uint(n)
	for w.nbits >= 8 {
		w.raw = append(w.raw, byte(w.buf&0xff))
		w.buf >>= 8
		w.nbits -= 8
	}
}

func (w *lzxBitWriter) writeHuffMSB(code uint32, bits int) {
	// LZX reads canonical Huffman bits MSB-first one bit at a time via LSB bit stream.
	for i := bits - 1; i >= 0; i-- {
		w.writeBitsLSB((code>>uint(i))&1, 1)
	}
}

func (w *lzxBitWriter) flushWordSwapped() []byte {
	if w.nbits > 0 {
		w.raw = append(w.raw, byte(w.buf&0xff))
		w.buf = 0
		w.nbits = 0
	}
	if len(w.raw)%2 != 0 {
		w.raw = append(w.raw, 0)
	}
	out := make([]byte, len(w.raw))
	for i := 0; i < len(w.raw); i += 2 {
		out[i] = w.raw[i+1]
		out[i+1] = w.raw[i]
	}
	return out
}

func TestLZXMethod2SolidBlock(t *testing.T) {
	// Build an LZX method-2 block (type 2: verbatim) producing two merged/solid files:
	//   file1 ("a.txt"): "ABAB"
	//   file2 ("b.txt"): "ABAB"
	// Solid stream = "ABABABAB" encoded as: 'A', 'B', match(dist=2, len=6)!
	//
	// Main tree symbols used:
	//   65 ('A'): len 2 -> canonical code 0b10
	//   66 ('B'): len 2 -> canonical code 0b11
	//   match(lenClass=3 => len=3+3=6, offsClass=2 => offs=2):
	//     sym = 256 + (3 << 5) + 2 = 354: len 1 -> canonical code 0b0
	var bw lzxBitWriter

	// Block type 2 (verbatim)
	bw.writeBitsLSB(2, 3)
	// Block size = 8 bytes (24 bits: 3 x 8-bit MSB bytes)
	bw.writeBitsLSB(0, 8)
	bw.writeBitsLSB(0, 8)
	bw.writeBitsLSB(8, 8)

	// Precode for main[0..255] (altMode=false, fix=0):
	// Symbols needed:
	//   15 (delta -15 => (0+17-15)%17 = 2): len 2 -> code 0b00
	//   17 (4..19 zeros):                   len 2 -> code 0b01
	//   18 (20..51 zeros):                  len 1 -> code 0b1? Wait: kraft for (1,2,2): 18->0 (len1), 15->10 (len2), 17->11 (len2)!
	var pre1 [20]uint32
	pre1[15] = 2
	pre1[17] = 2
	pre1[18] = 1
	for i := 0; i < 20; i++ {
		bw.writeBitsLSB(pre1[i], 4)
	}
	// Encode 256 lengths for [0..255]:
	//   0..64: 65 zeros = 45 zeros (18 + 25) + 20 zeros (18 + 0)
	//   65 ('A'): len 2 (sym 15)
	//   66 ('B'): len 2 (sym 15)
	//   67..255: 189 zeros = 51 + 51 + 51 + 36 zeros
	writeZeros := func(count int, altMode bool) {
		fix := 0
		if altMode {
			fix = 1
		}
		max18 := (1 << uint(5+fix)) - 1 + 20 - fix
		min18 := 20 - fix
		min17 := 4 - fix
		for count > 0 {
			switch {
			case count >= min18:
				n := count
				if n > max18 {
					n = max18
				}
				bw.writeHuffMSB(0, 1) // sym 18
				bw.writeBitsLSB(uint32(n-min18), 5+fix)
				count -= n
			case count >= min17:
				n := count
				if n > min17+15 {
					n = min17 + 15
				}
				bw.writeHuffMSB(0b11, 2) // sym 17
				bw.writeBitsLSB(uint32(n-min17), 4)
				count -= n
			default:
				// Only reached if < 3/4 zeros; avoid by splitting above.
				t.Fatalf("unexpected small zero remainder %d", count)
			}
		}
	}
	writeZeros(65, false)
	bw.writeHuffMSB(0b10, 2) // sym 15 => len 2
	bw.writeHuffMSB(0b10, 2) // sym 15 => len 2
	writeZeros(189, false)

	// Precode for main[256..767] (altMode=true, fix=1):
	// Index of sym 354 is 354 - 256 = 98!
	// Symbols needed:
	//   16 (delta -16 => (0+17-16)%17 = 1): len 2 -> code 0b10
	//   17 (3..18 zeros):                   len 2 -> code 0b11
	//   18 (19..82 zeros):                  len 1 -> code 0b0
	var pre2 [20]uint32
	pre2[16] = 2
	pre2[17] = 2
	pre2[18] = 1
	for i := 0; i < 20; i++ {
		bw.writeBitsLSB(pre2[i], 4)
	}
	// 0..97: 98 zeros; 98: len 1 (sym 16); 99..511: 413 zeros
	writeZeros(98, true)
	bw.writeHuffMSB(0b10, 2) // sym 16 => len 1
	writeZeros(413, true)

	// Emit symbols: 'A' (10), 'B' (11), match354 (0) [offsClass=2 has 0 extra bits, lenClass=3 has 0 extra bits].
	bw.writeHuffMSB(0b10, 2)
	bw.writeHuffMSB(0b11, 2)
	bw.writeHuffMSB(0b0, 1)

	compStream := bw.flushWordSwapped()

	// Build a valid 2-file solid Amiga LZX archive wrapping compStream.
	var arc bytes.Buffer
	arc.Write([]byte{'L', 'Z', 'X', 0, 0x0c, 0, 0x0a, 0x04, 0, 0})

	writeMemberHdr := func(name string, fsize, csize uint32, dataCRC uint32) {
		var hdr bytes.Buffer
		_ = binary.Write(&hdr, binary.LittleEndian, uint16(0x000f)) // attrs
		_ = binary.Write(&hdr, binary.LittleEndian, fsize)
		_ = binary.Write(&hdr, binary.LittleEndian, csize)
		hdr.WriteByte(10) // Amiga OS
		hdr.WriteByte(methodLZX)
		_ = binary.Write(&hdr, binary.LittleEndian, uint16(0)) // flags
		hdr.WriteByte(0)                                       // commentLen
		hdr.WriteByte(10)                                      // version
		_ = binary.Write(&hdr, binary.LittleEndian, uint16(0))
		_ = binary.Write(&hdr, binary.LittleEndian, uint32(0)) // date
		_ = binary.Write(&hdr, binary.LittleEndian, dataCRC)
		_ = binary.Write(&hdr, binary.LittleEndian, uint32(0)) // placeholder headerCRC
		hdr.WriteByte(byte(len(name)))
		hdr.WriteString(name)
		b := hdr.Bytes()
		hcrc := crc32.ChecksumIEEE(b)
		binary.LittleEndian.PutUint32(b[26:30], hcrc)
		arc.Write(b)
	}

	part := []byte("ABAB")
	writeMemberHdr("a.txt", 4, 0, crc32.ChecksumIEEE(part))
	writeMemberHdr("b.txt", 4, uint32(len(compStream)), crc32.ChecksumIEEE(part))
	arc.Write(compStream)

	f := &Format{}
	rawArc := arc.Bytes()
	r := bytes.NewReader(rawArc)
	if pr := f.Probe(r, int64(len(rawArc))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(rawArc)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract solid LZX failed: %v", err)
	}
	if string(sink.Files["a.txt"]) != "ABAB" || string(sink.Files["b.txt"]) != "ABAB" {
		t.Fatalf("unexpected LZX extracted files: %+v", sink.Files)
	}
}
