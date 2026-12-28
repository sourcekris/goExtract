package lzhuf

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"

	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

type msbWriter struct {
	buf   uint64
	nbits uint
	out   bytes.Buffer
}

func (w *msbWriter) writeBits(val uint32, n int) {
	w.buf = (w.buf << uint(n)) | uint64(val)
	w.nbits += uint(n)
	for w.nbits >= 8 {
		w.nbits -= 8
		w.out.WriteByte(byte((w.buf >> w.nbits) & 0xff))
	}
}

func (w *msbWriter) flush() []byte {
	if w.nbits > 0 {
		w.out.WriteByte(byte((w.buf << (8 - w.nbits)) & 0xff))
		w.buf = 0
		w.nbits = 0
	}
	return w.out.Bytes()
}

func TestDecodeLZ5LiteralsAndMatch(t *testing.T) {
	// LZ5 window starts at pos = 4078 (0xFEE).
	// Write 4 literals "ABCD" at 0xFEE..0xFF1, then a match of len 4 (len-3=1) at abs pos 0xFEE:
	//   flags = 0b00001111 (4 literals, then match)
	//   match bytes: x0 = 0xEE, x1 = (0xF << 4) | 0x01 = 0xF1
	//   Followed by another match referencing preloaded 13x 'Z' at pos 13*('Z') = 1170 (0x492), len 3 (0):
	//   x0 = 0x92, x1 = (0x4 << 4) | 0x00 = 0x40
	stream := []byte{
		0x0f, // bit 0..3 = literal, bit 4 = match, bit 5 = match
		'A', 'B', 'C', 'D',
		0xee, 0xf1, // abs pos 0xFEE, len 4 -> "ABCD"
		0x92, 0x40, // abs pos 0x492, len 3 -> "ZZZ"
	}
	want := []byte("ABCDABCDZZZ")

	var out bytes.Buffer
	if err := DecodeLZ5(bytes.NewReader(stream), &out, int64(len(want))); err != nil {
		t.Fatalf("DecodeLZ5 error: %v", err)
	}
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatalf("DecodeLZ5 = %q, want %q", out.String(), string(want))
	}
}

func TestDecodeLH5SingleAndMultiSymbolBlock(t *testing.T) {
	// Build a valid LH5 block encoding: 'A', 'B', match(len=4, dist=2) => "ABABAB".
	// Literals/lengths used: 'A' (65), 'B' (66), match len 4 => code 257 (253+4).
	// Assign canonical code lengths:
	//   65 ('A'): len 2 -> code 00
	//   66 ('B'): len 2 -> code 01
	//   257 (len 4): len 1 -> code 1? No, canonical shortest first:
	//   Wait: kraft sum for (len 1, len 2, len 2) = 1/2 + 1/4 + 1/4 = 1!
	//   Canonical assignment:
	//     len 1: sym 257 -> code 0
	//     len 2: sym 65  -> code 10, sym 66 -> code 11
	// Offset tree: single symbol ocode=1 (offset=1, dist=offset+1=2).
	var bw msbWriter

	// Block size = 3 codes ('A', 'B', match len 4).
	bw.writeBits(3, 16)

	// Meta tree: symbols needed for literals lengths:
	//   0: single zero, 1: 3..18 zeros, 2: 20..531 zeros, 3: len 1, 4: len 2.
	//   Give all 5 meta symbols (0..4) uniform code length 3 (wait: only need 1, 2, 3, 4 -> 4 symbols of length 2!).
	//   Actually, let's give meta symbols 1, 2, 3, 4 each length 2 (canonical codes: 1->00, 2->01, 3->10, 4->11).
	//   In readSmallTree(nbits=5, maxCodes=20, hasSkipAt3=true):
	//     ncodes = 5 (indices 0..4)
	//     idx 0: len 0 (3 bits: 000)
	//     idx 1: len 2 (3 bits: 010)
	//     idx 2: len 2 (3 bits: 010)
	//     skipAt3: 2 bits = 00 (skip 0)
	//     idx 3: len 2 (3 bits: 010)
	//     idx 4: len 2 (3 bits: 010)
	bw.writeBits(5, 5)
	bw.writeBits(0, 3)
	bw.writeBits(2, 3)
	bw.writeBits(2, 3)
	bw.writeBits(0, 2) // skip 0 at i==3
	bw.writeBits(2, 3)
	bw.writeBits(2, 3)

	// Literals tree (ncodes = 258: indices 0..257):
	//   0..64: 65 zeros -> meta sym 2 (01) + 9-bit (65 - 20 = 45)
	//   65: len 2 -> meta sym 4 (11)
	//   66: len 2 -> meta sym 4 (11)
	//   67..256: 190 zeros -> meta sym 2 (01) + 9-bit (190 - 20 = 170)
	//   257: len 1 -> meta sym 3 (10)
	bw.writeBits(258, 9)
	bw.writeBits(1, 2) // meta sym 2
	bw.writeBits(45, 9)
	bw.writeBits(3, 2) // meta sym 4 (len 2)
	bw.writeBits(3, 2) // meta sym 4 (len 2)
	bw.writeBits(1, 2) // meta sym 2
	bw.writeBits(170, 9)
	bw.writeBits(2, 2) // meta sym 3 (len 1)

	// Offset tree (offBits=4): ncodes=0 -> single value ocode=1 (4 bits).
	bw.writeBits(0, 4)
	bw.writeBits(1, 4)

	// Encoded symbols: 'A' (10), 'B' (11), len4 (0) [offset tree is single=1, 0 bits read, extraBits=0].
	bw.writeBits(0b10, 2)
	bw.writeBits(0b11, 2)
	bw.writeBits(0b0, 1)

	// Zero block terminator for Zoo mode.
	bw.writeBits(0, 16)

	stream := bw.flush()
	want := []byte("ABABAB")

	var out bytes.Buffer
	if err := DecodeLH5x(bytes.NewReader(stream), &out, int64(len(want)), VariantLH5, 0x00, true); err != nil {
		t.Fatalf("DecodeLH5x error: %v", err)
	}
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatalf("DecodeLH5x = %q, want %q", out.String(), string(want))
	}
}

func TestDecodeLH1AdaptiveRoundTrip(t *testing.T) {
	// Encode a sequence of literals + match using the exact same initial lh1State tree!
	var bw msbWriter
	enc := newLH1State()

	encodeChar := func(sym int) {
		// Walk from leaf (sym + lh1T) up to root (lh1R) collecting bits.
		var bits []uint32
		node := int(enc.prnt[sym+lh1T])
		for node != lh1R {
			parent := int(enc.prnt[node])
			left := int(enc.son[parent])
			if node == left {
				bits = append(bits, 0)
			} else {
				bits = append(bits, 1)
			}
			node = parent
		}
		for i := len(bits) - 1; i >= 0; i-- {
			bw.writeBits(bits[i], 1)
		}
		enc.update(sym)
	}

	// Emit "HELLO " as literals, then match dist=6 (offset=5 -> dCode=0 (3 bits: 000), low6=5 (6 bits: 000101)) len=6 (sym=253+6=259).
	for _, b := range []byte("HELLO ") {
		encodeChar(int(b))
	}
	encodeChar(253 + 6)
	// Position encoding for dist=5 (offset 5 -> c=0, i=5):
	// decodePosition reads 8 bits i; for dCode=0 (dLen=3), i in [0..31], j = 3-2 = 1 extra bit:
	// final low 6 bits = ((i << 1) | extra) & 0x3f = 5 => i = 2, extra = 1.
	bw.writeBits(2, 8)
	bw.writeBits(1, 1)

	stream := bw.flush()
	want := []byte("HELLO HELLO ")

	var out bytes.Buffer
	if err := DecodeLH1(bytes.NewReader(stream), &out, int64(len(want))); err != nil {
		t.Fatalf("DecodeLH1 error: %v", err)
	}
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatalf("DecodeLH1 = %q, want %q", out.String(), string(want))
	}
}

type memSink struct {
	entries []format.Entry
}

func (m *memSink) WriteEntry(e format.Entry, r io.Reader) error {
	if r != nil {
		if _, err := io.ReadAll(r); err != nil {
			return err
		}
	}
	m.entries = append(m.entries, e)
	return nil
}

func TestParseLHAMembersLevel0NoCRCAndStoredMismatch(t *testing.T) {
	// Build a minimal Level-0 LArc -lz4- stored header WITHOUT a 2-byte CRC16 (hdrSize = 20 + fnLen = 21).
	payload := []byte("LARC")
	hdr := make([]byte, 21)
	copy(hdr[0:5], "-lz4-")
	binary.LittleEndian.PutUint32(hdr[5:9], uint32(len(payload)))
	binary.LittleEndian.PutUint32(hdr[9:13], uint32(len(payload)))
	hdr[18] = 0 // level 0
	hdr[19] = 1 // fnLen
	hdr[20] = 'A'
	var sum byte
	for _, b := range hdr {
		sum += b
	}
	var arc bytes.Buffer
	arc.WriteByte(byte(len(hdr)))
	arc.WriteByte(sum)
	arc.Write(hdr)
	arc.Write(payload)
	arc.WriteByte(0)

	raw := arc.Bytes()
	members, err := ParseLHAMembers(bytes.NewReader(raw), int64(len(raw)), func(m string) bool { return m == "-lz4-" })
	if err != nil {
		t.Fatalf("ParseLHAMembers failed: %v", err)
	}
	if len(members) != 1 || members[0].HasCRC || members[0].Name != "A" {
		t.Fatalf("unexpected member: %+v", members)
	}

	// Stored member with mismatched OrigSize vs PackedSize must fail ExtractMember.
	bad := members[0]
	bad.OrigSize = int64(len(payload)) + 5
	bad.CRC16 = crc16.ChecksumARC(payload)
	if err := ExtractMember(bytes.NewReader(raw), bad, &memSink{}); err == nil {
		t.Fatalf("expected ExtractMember to reject stored size mismatch")
	}
}

func TestParseLHAMembersOS2EADirectoryAttribute(t *testing.T) {
	// OS/2 LHA archives can store directory extended attributes with method "-lh5-"
	// and DOS directory attribute bit 0x10 set in hdr[17] (e.g. fragglet/lhasa easubdir.lzh).
	eaPayload := []byte{0x01, 0x02, 0x03, 0x04}
	name := "subdir"
	hdr := make([]byte, 22+len(name))
	copy(hdr[0:5], "-lh5-")
	binary.LittleEndian.PutUint32(hdr[5:9], uint32(len(eaPayload)))
	binary.LittleEndian.PutUint32(hdr[9:13], uint32(len(eaPayload)))
	hdr[17] = 0x10 // DOS directory attribute
	hdr[18] = 0    // level 0
	hdr[19] = byte(len(name))
	copy(hdr[20:20+len(name)], name)
	var sum byte
	for _, b := range hdr {
		sum += b
	}
	var arc bytes.Buffer
	arc.WriteByte(byte(len(hdr)))
	arc.WriteByte(sum)
	arc.Write(hdr)
	arc.Write(eaPayload)
	arc.WriteByte(0)

	raw := arc.Bytes()
	members, err := ParseLHAMembers(bytes.NewReader(raw), int64(len(raw)), func(m string) bool { return m == "-lh5-" })
	if err != nil {
		t.Fatalf("ParseLHAMembers failed: %v", err)
	}
	if len(members) != 1 || !members[0].IsDir || members[0].Name != "subdir" {
		t.Fatalf("expected IsDir=true for DOS dir attribute 0x10, got %+v", members)
	}
	sink := &memSink{}
	if err := ExtractMember(bytes.NewReader(raw), members[0], sink); err != nil {
		t.Fatalf("ExtractMember(OS/2 EA dir) error: %v", err)
	}
	if len(sink.entries) != 1 || !sink.entries[0].IsDir {
		t.Fatalf("expected directory entry written to sink, got %+v", sink.entries)
	}
}

func TestDecodeLZSLiteralsAndMatch(t *testing.T) {
	// LZS ring buffer starts at pos = 2048 - 17 = 2031 (0x7EF), filled with ' '.
	// Emit 3 literals "XYZ" (stored at 0x7EF..0x7F1), then match at pos=0x7EF, len=3 (len-2=1) -> "XYZXYZ".
	var bw msbWriter
	for _, b := range []byte("XYZ") {
		bw.writeBits(1, 1)
		bw.writeBits(uint32(b), 8)
	}
	bw.writeBits(0, 1)
	bw.writeBits(0x7EF, 11)
	bw.writeBits(1, 4) // 1 + 2 = 3 bytes

	var out bytes.Buffer
	if err := DecodeLZS(bytes.NewReader(bw.flush()), &out, 6); err != nil {
		t.Fatalf("DecodeLZS error: %v", err)
	}
	if out.String() != "XYZXYZ" {
		t.Fatalf("DecodeLZS = %q, want %q", out.String(), "XYZXYZ")
	}
}

func TestDecodeLHXSingleSymbolBlock(t *testing.T) {
	// Verify VariantLHX (1 MiB window, 5-bit offset tree count up to 20 codes):
	// Block 1: single literal 'A', Block 2: single match len=5 (code=258) at ocode=0 (dist=1) -> "AAAAAA".
	var bw msbWriter
	bw.writeBits(1, 16)
	bw.writeBits(0, 5)
	bw.writeBits(0, 5)
	bw.writeBits(0, 9)
	bw.writeBits('A', 9)
	bw.writeBits(0, 5)
	bw.writeBits(0, 5)

	bw.writeBits(1, 16)
	bw.writeBits(0, 5)
	bw.writeBits(0, 5)
	bw.writeBits(0, 9)
	bw.writeBits(258, 9) // len = 258 - 253 = 5
	bw.writeBits(0, 5)
	bw.writeBits(0, 5) // ocode = 0 -> dist = 1

	var out bytes.Buffer
	if err := DecodeLH5x(bytes.NewReader(bw.flush()), &out, 6, VariantLHX, 0x20, false); err != nil {
		t.Fatalf("DecodeLH5x(VariantLHX) error: %v", err)
	}
	if out.String() != "AAAAAA" {
		t.Fatalf("DecodeLH5x(VariantLHX) = %q, want %q", out.String(), "AAAAAA")
	}
}
