package lzstac

import (
	"bytes"
	"testing"
)

type msbWriter struct {
	buf      []byte
	curByte  byte
	bitCount uint
}

func (w *msbWriter) writeBits(val uint32, n uint) {
	for i := int(n) - 1; i >= 0; i-- {
		w.curByte = (w.curByte << 1) | byte((val>>uint(i))&1)
		w.bitCount++
		if w.bitCount == 8 {
			w.buf = append(w.buf, w.curByte)
			w.curByte = 0
			w.bitCount = 0
		}
	}
}

func (w *msbWriter) writeLiteral(b byte) {
	w.writeBits(0, 1)
	w.writeBits(uint32(b), 8)
}

func (w *msbWriter) writeMatch(dist, length int) {
	w.writeBits(1, 1)
	if dist <= 127 {
		w.writeBits(1, 1)
		w.writeBits(uint32(dist), 7)
	} else {
		w.writeBits(0, 1)
		w.writeBits(uint32(dist), 11)
	}
	switch {
	case length == 2:
		w.writeBits(0, 2)
	case length == 3:
		w.writeBits(1, 2)
	case length == 4:
		w.writeBits(2, 2)
	case length == 5:
		w.writeBits(0x0c, 4)
	case length == 6:
		w.writeBits(0x0d, 4)
	case length == 7:
		w.writeBits(0x0e, 4)
	default:
		w.writeBits(0x0f, 4)
		rem := length - 8
		for rem >= 15 {
			w.writeBits(15, 4)
			rem -= 15
		}
		w.writeBits(uint32(rem), 4)
	}
}

func (w *msbWriter) writeStop() {
	w.writeBits(1, 1)
	w.writeBits(1, 1)
	w.writeBits(0, 7)
	if w.bitCount > 0 {
		w.curByte <<= 8 - w.bitCount
		w.buf = append(w.buf, w.curByte)
		w.curByte = 0
		w.bitCount = 0
	}
}

func TestDecodeLiteralsAndMatches(t *testing.T) {
	var bw msbWriter
	for _, b := range []byte("ABCD") {
		bw.writeLiteral(b)
	}
	bw.writeMatch(4, 4)  // ABCD
	bw.writeMatch(2, 6)  // CDCDCD
	bw.writeMatch(1, 25) // 25 x 'D' (tests nibble extension >= 15)
	bw.writeStop()

	want := append([]byte("ABCDABCDCDCDCD"), bytes.Repeat([]byte{'D'}, 25)...)
	got, consumed, err := Decode(bw.buf, Options{SingleBlock: false})
	if err != nil {
		t.Fatalf("Decode error: %v", err)
	}
	if consumed != len(bw.buf) {
		t.Fatalf("consumed = %d, want %d", consumed, len(bw.buf))
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestDecodeSingleVsMultiBlock(t *testing.T) {
	var bw msbWriter
	for _, b := range []byte("ONE") {
		bw.writeLiteral(b)
	}
	bw.writeStop()
	block1Len := len(bw.buf)
	for _, b := range []byte("TWO") {
		bw.writeLiteral(b)
	}
	bw.writeStop()

	gotAll, _, err := Decode(bw.buf, Options{SingleBlock: false})
	if err != nil || string(gotAll) != "ONETWO" {
		t.Fatalf("multi-block = (%q, %v), want ONETWO", gotAll, err)
	}

	gotOne, consumed, err := Decode(bw.buf, Options{SingleBlock: true})
	if err != nil || string(gotOne) != "ONE" || consumed != block1Len {
		t.Fatalf("single-block = (%q, %d, %v), want (ONE, %d, nil)", gotOne, consumed, err, block1Len)
	}
}

func TestDecodeErrors(t *testing.T) {
	// Missing stop code.
	if _, _, err := Decode([]byte{0x00, 0x41}, Options{}); err == nil {
		t.Fatal("expected error for missing stop code")
	}
	// Invalid 11-bit offset == 0: bits 1, 0, 00000000000
	if _, _, err := Decode([]byte{0x80, 0x00}, Options{}); err == nil {
		t.Fatal("expected error for 11-bit zero offset")
	}
	// Empty disallowed.
	if _, _, err := Decode(nil, Options{DisallowZeroBlocks: true}); err == nil {
		t.Fatal("expected error for empty input when DisallowZeroBlocks=true")
	}
	// MaxOutput limit.
	var bw msbWriter
	bw.writeLiteral('A')
	bw.writeMatch(1, 20)
	bw.writeStop()
	if _, _, err := Decode(bw.buf, Options{MaxOutput: 10}); err == nil {
		t.Fatal("expected MaxOutput limit error")
	}
}
