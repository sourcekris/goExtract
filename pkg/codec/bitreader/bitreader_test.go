package bitreader

import (
	"bytes"
	"testing"
)

func TestMSBReader(t *testing.T) {
	// 0xA5 = 1010_0101, 0x3C = 0011_1100, 0xF0 = 1111_0000
	r := NewMSB(bytes.NewReader([]byte{0xA5, 0x3C, 0xF0}))

	b0, err := r.ReadBit()
	if err != nil || b0 != 1 {
		t.Fatalf("ReadBit = (%d, %v), want 1", b0, err)
	}
	// Next 3 bits: 010 (2)
	v, err := r.ReadBits(3)
	if err != nil || v != 0b010 {
		t.Fatalf("ReadBits(3) = (%b, %v), want 010", v, err)
	}
	// Peek next 8 bits across byte boundary: 0101_0011 (0x53)
	p, err := r.PeekBits(8)
	if err != nil || p != 0x53 {
		t.Fatalf("PeekBits(8) = (0x%02X, %v), want 0x53", p, err)
	}
	if err := r.SkipBits(4); err != nil {
		t.Fatalf("SkipBits(4) error: %v", err)
	}
	// Now aligned on 0x3C; read 4 bits -> 0011, then AlignByte -> should skip low nibble and land on 0xF0.
	v, err = r.ReadBits(4)
	if err != nil || v != 0x3 {
		t.Fatalf("ReadBits(4) = (0x%X, %v), want 0x3", v, err)
	}
	r.AlignByte()
	v, err = r.ReadBits(8)
	if err != nil || v != 0xF0 {
		t.Fatalf("after AlignByte ReadBits(8) = (0x%02X, %v), want 0xF0", v, err)
	}
}

func TestLSBReader(t *testing.T) {
	// 0xA5 = 1010_0101 (LSB first: 1,0,1,0,0,1,0,1), 0x3C = 0011_1100, 0xF0 = 1111_0000
	r := NewLSB(bytes.NewReader([]byte{0xA5, 0x3C, 0xF0}))

	b0, err := r.ReadBit()
	if err != nil || b0 != 1 {
		t.Fatalf("ReadBit = (%d, %v), want 1", b0, err)
	}
	// Next 3 bits LSB-first from 0xA5>>1 (0101_0010): 0b010 = 2
	v, err := r.ReadBits(3)
	if err != nil || v != 0b010 {
		t.Fatalf("ReadBits(3) = (%b, %v), want 010", v, err)
	}
	// Peek next 8 bits: high nibble of 0xA5 (0xA) in low 4 bits, low nibble of 0x3C (0xC) in high 4 bits -> 0xCA
	p, err := r.PeekBits(8)
	if err != nil || p != 0xCA {
		t.Fatalf("PeekBits(8) = (0x%02X, %v), want 0xCA", p, err)
	}
	if err := r.SkipBits(4); err != nil {
		t.Fatalf("SkipBits(4) error: %v", err)
	}
	v, err = r.ReadBits(4)
	if err != nil || v != 0xC {
		t.Fatalf("ReadBits(4) = (0x%X, %v), want 0xC", v, err)
	}
	r.AlignByte()
	v, err = r.ReadBits(8)
	if err != nil || v != 0xF0 {
		t.Fatalf("after AlignByte ReadBits(8) = (0x%02X, %v), want 0xF0", v, err)
	}
}
