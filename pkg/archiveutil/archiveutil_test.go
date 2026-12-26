package archiveutil

import (
	"bytes"
	"errors"
	"testing"
)

func TestCheckAndAllocOutput(t *testing.T) {
	capHint, err := CheckOutputSize(1024, 0)
	if err != nil || capHint != 1024 {
		t.Fatalf("CheckOutputSize(1024) = (%d, %v), want (1024, nil)", capHint, err)
	}

	capHint, err = CheckOutputSize(64<<20, 0)
	if err != nil || int64(capHint) != MaxPreallocBytes {
		t.Fatalf("CheckOutputSize(64MiB) = (%d, %v), want (%d, nil)", capHint, err, MaxPreallocBytes)
	}

	if _, err := CheckOutputSize(-1, 0); err == nil {
		t.Fatal("expected error on negative size")
	}
	if _, err := CheckOutputSize(DefaultMaxMemberBytes+1, 0); !errors.Is(err, ErrSizeLimitExceeded) {
		t.Fatalf("expected ErrSizeLimitExceeded, got %v", err)
	}

	b, err := AllocOutput(0)
	if err != nil || b != nil {
		t.Fatalf("AllocOutput(0) = (%v, %v), want (nil, nil)", b, err)
	}
	b, err = AllocOutput(16)
	if err != nil || len(b) != 16 {
		t.Fatalf("AllocOutput(16) = (len=%d, %v), want 16", len(b), err)
	}
	if _, err := AllocOutput(1 << 30); !errors.Is(err, ErrSizeLimitExceeded) {
		t.Fatalf("AllocOutput(1GiB) err = %v, want ErrSizeLimitExceeded", err)
	}
}

func TestReadSlice(t *testing.T) {
	src := []byte("0123456789abcdef")
	r := bytes.NewReader(src)

	got, err := ReadSlice(r, int64(len(src)), 4, 6)
	if err != nil || string(got) != "456789" {
		t.Fatalf("ReadSlice = (%q, %v), want 456789", got, err)
	}
	if _, err := ReadSlice(r, int64(len(src)), 12, 6); err == nil {
		t.Fatal("expected bounds error")
	}
	if _, err := ReadSlice(r, int64(len(src)), -1, 2); err == nil {
		t.Fatal("expected negative offset error")
	}
}

func TestCleanNameAndUndoDelta(t *testing.T) {
	name, err := CleanName([]byte("\\SUB\\DIR\\HELLO.TXT\x00garbage\x01"))
	if err != nil || name != "SUB/DIR/HELLO.TXT" {
		t.Fatalf("CleanName = (%q, %v), want SUB/DIR/HELLO.TXT", name, err)
	}
	if _, err := CleanName([]byte("bad\x07name")); err == nil {
		t.Fatal("expected control-char error")
	}
	if _, err := CleanName([]byte("///\x00")); err == nil {
		t.Fatal("expected empty-name error")
	}

	buf := []byte{10, 2, 3, 4}
	UndoDelta(buf, 1)
	if !bytes.Equal(buf, []byte{10, 12, 15, 19}) {
		t.Fatalf("UndoDelta(1) = %v, want [10 12 15 19]", buf)
	}

	hdr := []byte{1, 2, 0xAA, 0xBB, 5, 6}
	c1 := CRC16HoleIEEE(hdr, 2)
	hdr2 := []byte{1, 2, 0, 0, 5, 6}
	c2 := CRC16HoleIEEE(hdr2, 2)
	if c1 != c2 {
		t.Fatalf("CRC16HoleIEEE did not zero hole: %04x != %04x", c1, c2)
	}
}
