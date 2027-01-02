package dosexec

import (
	"bytes"
	"testing"
)

func TestHeaderRoundTripAndGeometry(t *testing.T) {
	h := Header{
		NumRelocs:   3,
		HeaderParas: 2,
		MinAlloc:    0x10,
		MaxAlloc:    0xFFFF,
		SS:          0x20,
		SP:          0x80,
		IP:          0x10,
		CS:          0x05,
		RelocOffset: 28,
	}
	h.SetFileSize(1024 + 123)
	raw := h.Encode()
	got, err := ParseHeader(bytes.NewReader(raw[:]))
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}
	if got != h {
		t.Fatalf("round-trip mismatch:\ngot  %+v\nwant %+v", got, h)
	}
	if got.StartCode() != 32 {
		t.Fatalf("StartCode = %d, want 32", got.StartCode())
	}
	if got.EntryPoint() != 32+5*16+0x10 {
		t.Fatalf("EntryPoint = %d, want %d", got.EntryPoint(), 32+5*16+0x10)
	}
	if got.EndDOSCode(true) != 1024+123 {
		t.Fatalf("EndDOSCode = %d, want %d", got.EndDOSCode(true), 1024+123)
	}
	if PadTo(29, 16) != 32 || PadTo(32, 16) != 32 {
		t.Fatalf("PadTo failed")
	}
}
