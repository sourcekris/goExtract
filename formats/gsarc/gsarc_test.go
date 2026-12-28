package gsarc_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/formats/gsarc"
	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildARCMember(method byte, name string, packed, orig []byte) []byte {
	var buf bytes.Buffer
	buf.WriteByte(0x1a)
	buf.WriteByte(method)
	var nb [13]byte
	copy(nb[:12], name)
	buf.Write(nb[:])
	var u32 [4]byte
	var u16 [2]byte
	binary.LittleEndian.PutUint32(u32[:], uint32(len(packed)))
	buf.Write(u32[:])
	binary.LittleEndian.PutUint16(u16[:], 0x5428) // DOS date
	buf.Write(u16[:])
	binary.LittleEndian.PutUint16(u16[:], 0x7386) // DOS time
	buf.Write(u16[:])
	binary.LittleEndian.PutUint16(u16[:], crc16.ChecksumARC(orig))
	buf.Write(u16[:])
	if method != 1 {
		binary.LittleEndian.PutUint32(u32[:], uint32(len(orig)))
		buf.Write(u32[:])
	}
	buf.Write(packed)
	return buf.Bytes()
}

func TestGSARCGoldenFixture(t *testing.T) {
	data := testutil.DecodeGzipBase64(t, "H4sIAM0E2WEC/5NiMmCwEXMr4mBgYBARFQZRGiFtxV//gFjuwY5BzgGO3lIM/5gYGUDgHwMA3KdOsDEAAAA=")
	f := &gsarc.Format{}
	r := bytes.NewReader(data)
	sz := int64(len(data))

	pr := f.Probe(r, sz)
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "PAK" {
		t.Fatalf("Probe(GSARC) = %+v, want Exact variant PAK", pr)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(GSARC) error: %v", err)
	}
	if string(sink.Files["0"]) != "GSARCPAK" {
		t.Fatalf("Extract(GSARC) '0' = %q, want GSARCPAK", string(sink.Files["0"]))
	}
}

func TestGSARCPackedAndPAKPathTrailerAndDistilledAndCrushed(t *testing.T) {
	// 1. Method 3 (Packed RLE90): "AAAAAB" -> 'A', 0x90, 5, 'B'
	origRLE := []byte("AAAAAB")
	packedRLE := []byte{'A', 0x90, 5, 'B'}

	// 2. Method 10 (PAK Crushed): literal-bit mode (0 + 8-bit literal) for "HI", then EOF (1 + 1-bit 0 = sym 256).
	// LSB-first bits:
	// 'H' (0x48 = 01001000): 0, then 0,0,0,1,0,0,1,0 (9 bits)
	// 'I' (0x49 = 01001001): 0, then 1,0,0,1,0,0,1,0 (9 bits)
	// EOF (sym 256): 1, then 0 (1-bit 0 -> 256+0 = 256) (2 bits)
	// Total 20 bits (LSB-first):
	// bit 0..7:   0 0 0 0 1 0 0 1 = 0x90
	// bit 8..15:  0 0 1 0 0 1 0 0 = 0x24
	// bit 16..19: 1 0 1 0         = 0x05
	origCrush := []byte("HI")
	packedCrush := []byte{0x90, 0x24, 0x05}

	// 3. Method 11 (PAK Distilled): 2-node tree rooted at 0:
	// numNodes = 2, codeLen = 9: node[0] = 2 + 'Z' (92), node[1] = 2 + 256 (258 = EOF).
	// Wait: let's encode 2x9 = 18 bits LSB-first + stream bits: 0 ('Z'), 0 ('Z'), 1 (EOF) = 21 bits.
	// node[0] = 92  = 0b001011100 (bits 0..8)
	// node[1] = 258 = 0b100000010 (bits 9..17)
	// stream: 0 (bit 18), 0 (bit 19), 1 (bit 20)
	// bits 0..7:   01011100 -> 0x5C
	// bits 8..15:  00000100 (bit8=0, bits9..15 = 0,1,0,0,0,0,0 -> 0x04)
	// bits 16..23: bit16=0, bit17=1, bit18=0, bit19=0, bit20=1 -> 0b00010010 = 0x12
	origDistill := []byte("ZZ")
	packedDistill := []byte{0x02, 0x00, 0x09, 0x5c, 0x04, 0x12}

	var arc bytes.Buffer
	arc.Write(buildARCMember(3, "RLE.TXT", packedRLE, origRLE))
	arc.Write(buildARCMember(10, "CRUSH.TXT", packedCrush, origCrush))
	arc.Write(buildARCMember(11, "DIST.TXT", packedDistill, origDistill))
	arc.Write([]byte{0x1a, 0x00})

	// Append PAK 0xFE extended path record for file #2 ("SUB\DIR").
	arc.Write([]byte{0xfe, 0x02, 0x02, 0x00, 0x07, 0x00, 0x00, 0x00})
	arc.WriteString(`SUB\DIR`)
	arc.Write([]byte{0xfe, 0x00})

	f := &gsarc.Format{}
	raw := arc.Bytes()
	r := bytes.NewReader(raw)
	sz := int64(len(raw))

	pr := f.Probe(r, sz)
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "PAK" {
		t.Fatalf("Probe = %+v, want Exact PAK", pr)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["RLE.TXT"]) != "AAAAAB" {
		t.Fatalf("RLE.TXT = %q, want AAAAAB", string(sink.Files["RLE.TXT"]))
	}
	if string(sink.Files["SUB/DIR/CRUSH.TXT"]) != "HI" {
		t.Fatalf("SUB/DIR/CRUSH.TXT = %q, want HI", string(sink.Files["SUB/DIR/CRUSH.TXT"]))
	}
	if string(sink.Files["DIST.TXT"]) != "ZZ" {
		t.Fatalf("DIST.TXT = %q, want ZZ", string(sink.Files["DIST.TXT"]))
	}
}

func TestGSARCDistill11SpacePreHistory(t *testing.T) {
	// Verify PAK Method 11 Distill initializes its 8 KiB ring buffer with ASCII space (0x20),
	// matching NoGate PAK 2.51 when a match references bytes before offset 0.
	// Build a 2-node tree: bit 0 -> match len 3 (sym 0x101 = 257), bit 1 -> EOF (sym 256).
	// Offset sym 0 = 3 bits 0b000, extraLen = 0 (pos=0 < 4) => dist = 1 => reads 3 spaces from pre-history.
	// node[0] = 2 + 257 = 259 = 0b100000011 (9 bits, bits 0..8)
	// node[1] = 2 + 256 = 258 = 0b100000010 (9 bits, bits 9..17)
	// stream: 0 (match len 3), 0,0,0 (offSym 0 => dist 1), 1 (EOF) = 5 bits (bits 18..22)
	// bits 0..7:   00000011 = 0x03
	// bits 8..15:  00000101 (bit8=1, bits9..15 = 0,1,0,0,0,0,0 -> 0b00000101 = 0x05)
	// bits 16..23: bit16=0, bit17=1, bit18..21=0, bit22=1 -> 0b01000010 = 0x42
	packed := []byte{0x02, 0x00, 0x09, 0x03, 0x05, 0x42}
	got, err := gsarc.DecodeARCMethod(11, bytes.NewReader(packed), 3)
	if err != nil {
		t.Fatalf("DecodeARCMethod(11) error: %v", err)
	}
	if string(got) != "   " {
		t.Fatalf("Distill-11 pre-history = %q, want 3 spaces", string(got))
	}
}
