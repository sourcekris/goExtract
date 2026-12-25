package lzhuf

import (
	"bytes"
	"testing"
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
