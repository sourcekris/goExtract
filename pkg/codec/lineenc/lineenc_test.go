package lineenc

import (
	"bytes"
	"strings"
	"testing"
)

type errAtReader struct {
	head     []byte
	maxAllow int64
	t        *testing.T
}

func (e *errAtReader) ReadAt(p []byte, off int64) (int, error) {
	if off >= e.maxAllow {
		e.t.Fatalf("Probe read at offset %d beyond bounded preamble %d", off, e.maxAllow)
	}
	if off >= int64(len(e.head)) {
		for i := range p {
			p[i] = 'A'
		}
		return len(p), nil
	}
	n := copy(p, e.head[off:])
	return n, nil
}

func TestProbeBoundedOnHugeFiles(t *testing.T) {
	uuSpec := &Spec{
		ID:     "uue",
		Method: "UUencode",
		DecodeChar: func(b byte) (byte, bool) {
			if b < 0x20 || b > 0x60 {
				return 0, false
			}
			return (b - 0x20) & 0x3f, true
		},
		IsZeroLine:   func(l string) bool { return l == "" || l == "`" || l == " " },
		RejectMetaFX: true,
	}

	// 1. Huge non-UUE file (100 MiB) must not be scanned past 64 KiB.
	hugeNonUUE := &errAtReader{
		head:     bytes.Repeat([]byte("ordinary log line without header\n"), 2048),
		maxAllow: maxProbePreambleBytes + 4096,
		t:        t,
	}
	if uuSpec.Probe(hugeNonUUE, 100<<20) {
		t.Fatal("expected false on huge non-UUE stream")
	}

	// 2. Huge valid UUE file (100 MiB) with valid header + 20 valid 45-byte lines in first 2 KiB
	// must match Probe without reading past 64 KiB.
	var sb strings.Builder
	sb.WriteString("begin 644 big.bin\n")
	for i := 0; i < 20; i++ {
		sb.WriteString("M04)#1$5&1TA)2DM,34Y/4%%24U155E=865I;7%U>7V!A8F-D969G:&EJ:VQM\n")
	}
	hugeValidUUE := &errAtReader{
		head:     []byte(sb.String()),
		maxAllow: maxProbePreambleBytes + 4096,
		t:        t,
	}
	if !uuSpec.Probe(hugeValidUUE, 100<<20) {
		t.Fatal("expected true on huge valid UUE stream")
	}
}
