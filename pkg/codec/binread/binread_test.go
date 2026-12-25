package binread

import (
	"bytes"
	"errors"
	"testing"
)

func TestCursorReadAndBounds(t *testing.T) {
	raw := []byte{
		0x42,                   // U8
		0x34, 0x12,             // U16LE = 0x1234
		0x56, 0x78,             // U16BE = 0x5678
		0x04, 0x03, 0x02, 0x01, // U32LE = 0x01020304
		0xDE, 0xAD, 0xBE, 0xEF, // U32BE = 0xDEADBEEF
		'h', 'i', 0x00,         // CString "hi"
	}

	c := New(bytes.NewReader(raw), int64(len(raw)))

	u8, err := c.ReadU8()
	if err != nil || u8 != 0x42 {
		t.Fatalf("ReadU8 = (0x%02X, %v)", u8, err)
	}
	u16le, err := c.ReadU16LE()
	if err != nil || u16le != 0x1234 {
		t.Fatalf("ReadU16LE = (0x%04X, %v)", u16le, err)
	}
	u16be, err := c.ReadU16BE()
	if err != nil || u16be != 0x5678 {
		t.Fatalf("ReadU16BE = (0x%04X, %v)", u16be, err)
	}
	peek, err := c.PeekU32LE()
	if err != nil || peek != 0x01020304 {
		t.Fatalf("PeekU32LE = (0x%08X, %v)", peek, err)
	}
	u32le, err := c.ReadU32LE()
	if err != nil || u32le != 0x01020304 {
		t.Fatalf("ReadU32LE = (0x%08X, %v)", u32le, err)
	}
	u32be, err := c.ReadU32BE()
	if err != nil || u32be != 0xDEADBEEF {
		t.Fatalf("ReadU32BE = (0x%08X, %v)", u32be, err)
	}
	s, err := c.ReadCString(16)
	if err != nil || s != "hi" {
		t.Fatalf("ReadCString = (%q, %v)", s, err)
	}
	if c.Remaining() != 0 {
		t.Fatalf("Remaining = %d, want 0", c.Remaining())
	}

	if _, err := c.ReadU8(); !errors.Is(err, ErrOutOfBounds) {
		t.Fatalf("expected ErrOutOfBounds at EOF, got %v", err)
	}
	if err := c.SetOffset(-1); !errors.Is(err, ErrOutOfBounds) {
		t.Fatalf("expected ErrOutOfBounds on negative SetOffset, got %v", err)
	}
	if _, err := c.Section(10, 100); !errors.Is(err, ErrOutOfBounds) {
		t.Fatalf("expected ErrOutOfBounds on oversized section, got %v", err)
	}
}
