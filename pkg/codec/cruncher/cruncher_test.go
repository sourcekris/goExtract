package cruncher

import (
	"bytes"
	"testing"
)

func TestRotateBits(t *testing.T) {
	if got := RotateBits(0b10110, 5); got != 0b01101 {
		t.Fatalf("RotateBits(10110, 5) = %b, want 01101", got)
	}
	if got := RotateBits(0x80, 8); got != 0x01 {
		t.Fatalf("RotateBits(0x80, 8) = 0x%x, want 0x01", got)
	}
}

func TestForwardAndBackwardInputs(t *testing.T) {
	buf := []byte{0x12, 0x34, 0x56, 0x78}
	fi, err := NewForwardInput(buf, 0, len(buf), 1)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := fi.ReadBE16(); err != nil || v != 0x1234 {
		t.Fatalf("ForwardInput.ReadBE16 = (%x, %v)", v, err)
	}
	if v, err := fi.ReadLE16(); err != nil || v != 0x7856 {
		t.Fatalf("ForwardInput.ReadLE16 = (%x, %v)", v, err)
	}
	// Overrun allowance of 1 returns 0 once, then fails.
	if b, err := fi.ReadByte(); err != nil || b != 0 {
		t.Fatalf("ForwardInput overrun = (%x, %v)", b, err)
	}
	if _, err := fi.ReadByte(); err == nil {
		t.Fatal("expected EOF error past overrun allowance")
	}

	bi, err := NewBackwardInput(buf, 0, len(buf))
	if err != nil {
		t.Fatal(err)
	}
	if v, err := bi.ReadBE32(); err != nil || v != 0x12345678 {
		t.Fatalf("BackwardInput.ReadBE32 = (%x, %v)", v, err)
	}
	if !bi.EOF() {
		t.Fatal("expected BackwardInput EOF")
	}
	if _, err := bi.ReadByte(); err == nil {
		t.Fatal("expected BackwardInput error at EOF")
	}
}

func TestBitReaders(t *testing.T) {
	fi, _ := NewForwardInput([]byte{0b10110010, 0x55}, 0, 2, 0)
	lsb := NewLSBBitReader(fi)
	if v, err := lsb.ReadBits8(4); err != nil || v != 0b0010 {
		t.Fatalf("LSBBitReader(4) = (%b, %v)", v, err)
	}
	if v, err := lsb.ReadBits8(4); err != nil || v != 0b1011 {
		t.Fatalf("LSBBitReader(4) = (%b, %v)", v, err)
	}

	fi2, _ := NewForwardInput([]byte{0b10110010, 0x55}, 0, 2, 0)
	msb := NewMSBBitReader(fi2)
	if v, err := msb.ReadBits8(4); err != nil || v != 0b1011 {
		t.Fatalf("MSBBitReader(4) = (%b, %v)", v, err)
	}
	if v, err := msb.ReadBits8(4); err != nil || v != 0b0010 {
		t.Fatalf("MSBBitReader(4) = (%b, %v)", v, err)
	}
}

func TestForwardAndBackwardOutputs(t *testing.T) {
	raw := make([]byte, 8)
	fo, err := NewForwardOutput(raw, 0, len(raw))
	if err != nil {
		t.Fatal(err)
	}
	_ = fo.WriteByte('A')
	_ = fo.WriteByte('B')
	if err := fo.Copy(2, 6); err != nil {
		t.Fatal(err)
	}
	if !fo.EOF() || string(raw) != "ABABABAB" {
		t.Fatalf("ForwardOutput = %q (eof=%v)", raw, fo.EOF())
	}

	raw2 := make([]byte, 6)
	bo, err := NewBackwardOutput(raw2, 0, len(raw2))
	if err != nil {
		t.Fatal(err)
	}
	_ = bo.WriteByte('!')
	_ = bo.WriteByte('O')
	if err := bo.Copy(2, 4); err != nil {
		t.Fatal(err)
	}
	if !bo.EOF() || string(raw2) != "O!O!O!" {
		t.Fatalf("BackwardOutput = %q (eof=%v)", raw2, bo.EOF())
	}
	if err := bo.WriteByte('X'); err == nil {
		t.Fatal("expected BackwardOutput overflow error")
	}
}

func TestVLCAndHuffTree(t *testing.T) {
	vlc := NewVLC(1, 2, 4)
	fi, _ := NewForwardInput([]byte{0b1100_0000}, 0, 1, 0)
	msb := NewMSBBitReader(fi)
	v, err := vlc.DecodeCascade(msb.ReadBits8)
	if err != nil || v != 3 {
		t.Fatalf("VLC.DecodeCascade = (%d, %v), want 3", v, err)
	}

	// Negative bit length resets offset to 0.
	vlcNeg := NewVLC(2, -3)
	fi2, _ := NewForwardInput([]byte{0b101_00000}, 0, 1, 0)
	msb2 := NewMSBBitReader(fi2)
	v2, err := vlcNeg.Decode(msb2.ReadBits8, 1)
	if err != nil || v2 != 5 {
		t.Fatalf("VLC negative reset = (%d, %v), want 5", v2, err)
	}

	h := &HuffTree{}
	if err := h.CreateOrderly([]uint8{1, 2, 2}); err != nil {
		t.Fatal(err)
	}
	// Canonical codes: 0 -> 0, 1 -> 10, 2 -> 11.
	fi3, _ := NewForwardInput([]byte{0b0_10_11_000}, 0, 1, 0)
	msb3 := NewMSBBitReader(fi3)
	readBit := func() (uint32, error) { return msb3.ReadBits8(1) }
	var syms []byte
	for i := 0; i < 3; i++ {
		s, err := h.Decode(readBit)
		if err != nil {
			t.Fatal(err)
		}
		syms = append(syms, byte('A'+s))
	}
	if !bytes.Equal(syms, []byte("ABC")) {
		t.Fatalf("HuffTree decoded = %q, want ABC", syms)
	}

	if v, err := ReadBE16([]byte{0x12, 0x34}, 0); err != nil || v != 0x1234 {
		t.Fatalf("ReadBE16 = (%x, %v)", v, err)
	}
	if _, err := ReadBE32([]byte{1, 2}, 0); err == nil {
		t.Fatal("expected ReadBE32 OOB error")
	}
}

func TestForwardOutputCopyPrev(t *testing.T) {
	prev := []byte("HELLO_")
	dst := make([]byte, 8)
	fo, err := NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		t.Fatal(err)
	}
	if err := fo.WriteByte('W'); err != nil {
		t.Fatal(err)
	}
	// Copy 5 bytes starting 6 bytes back ("ELLO_" from prev, then 'W' from dst).
	if err := fo.CopyPrev(6, 6, prev); err != nil {
		t.Fatal(err)
	}
	if err := fo.WriteByte('!'); err != nil {
		t.Fatal(err)
	}
	if string(dst) != "WELLO_W!" {
		t.Fatalf("CopyPrev = %q, want %q", string(dst), "WELLO_W!")
	}
	if err := fo.CopyPrev(100, 1, prev); err == nil {
		t.Fatal("expected OOB CopyPrev error")
	}
}

func TestDynamicHuffman(t *testing.T) {
	d, err := NewDynamicHuffman(4, 4)
	if err != nil {
		t.Fatal(err)
	}
	// Initial balanced 4-leaf tree: codes 00, 01, 10, 11 map to 4 distinct leaves.
	seen := map[uint32]bool{}
	for bits := uint32(0); bits < 4; bits++ {
		idx := 0
		sym, err := d.Decode(func() (uint32, error) {
			b := (bits >> (1 - idx)) & 1
			idx++
			return b, nil
		})
		if err != nil {
			t.Fatalf("Decode(%02b) error: %v", bits, err)
		}
		seen[sym] = true
	}
	if len(seen) != 4 {
		t.Fatalf("expected 4 distinct leaves, got %v", seen)
	}
	for i := 0; i < 10; i++ {
		d.Update(0)
	}
	if d.MaxFrequency() != 14 {
		t.Fatalf("MaxFrequency = %d, want 14", d.MaxFrequency())
	}
	d.Halve()
	if d.MaxFrequency() >= 14 {
		t.Fatalf("MaxFrequency did not decrease after Halve: %d", d.MaxFrequency())
	}
	if _, err := NewDynamicHuffman(4, 5); err == nil {
		t.Fatal("expected error for initialCount > maxCount")
	}
}
