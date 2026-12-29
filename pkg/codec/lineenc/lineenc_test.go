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

func TestShortModesLineChecksumsAndUnpaddedXXE(t *testing.T) {
	uuSpec := &Spec{
		ID:     "uue",
		Method: "UUencode",
		DecodeChar: func(b byte) (byte, bool) {
			if b < 0x20 || b > 0x60 {
				return 0, false
			}
			return (b - 0x20) & 0x3f, true
		},
		IsZeroLine:        func(l string) bool { return l == "" || l == "`" || l == "``" || l == " " || l == "  " },
		RejectMetaFX:      true,
		AllowLineChecksum: true,
	}

	// 1-digit mode ("begin 0 ...") + Dumas trailing per-line checksum char ('Z') + "``" zero line.
	uueData := "begin 0 hello.txt\n%2&5L;&\\`Z\n``\nend\n"
	members, err := uuSpec.ParseAll(strings.NewReader(uueData), int64(len(uueData)))
	if err != nil || len(members) != 1 || members[0].Name != "hello.txt" || string(members[0].Data) != "Hello" {
		t.Fatalf("UUE short-mode/checksum ParseAll = (%+v, %v)", members, err)
	}

	// 2-digit mode ("begin 05 ...")
	uueData2 := "begin 05 sub.bin\n#04)#\n`\nend\n"
	members2, err := uuSpec.ParseAll(strings.NewReader(uueData2), int64(len(uueData2)))
	if err != nil || len(members2) != 1 || string(members2[0].Data) != "ABC" {
		t.Fatalf("UUE 2-digit mode ParseAll = (%+v, %v)", members2, err)
	}

	// XXencode with omitted final unused padding char (2 bytes = 16 bits -> 3 chars instead of 4).
	const xxAlpha = "+-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	xxSpec := &Spec{
		ID:     "xxe",
		Method: "XXencode",
		DecodeChar: func(b byte) (byte, bool) {
			idx := strings.IndexByte(xxAlpha, b)
			if idx < 0 {
				return 0, false
			}
			return byte(idx), true
		},
		IsZeroLine: func(l string) bool { return l == "" || l == "+" },
	}
	// Encode "Hi" (0x48, 0x69): bits 010010 000110 1001(00) -> 18='G', 6='4', 36='Y' (omit 4th '+')
	xxData := "begin 644 hi.txt\n0G4Y\n+\nend\n"
	members3, err := xxSpec.ParseAll(strings.NewReader(xxData), int64(len(xxData)))
	if err != nil || len(members3) != 1 || string(members3[0].Data) != "Hi" {
		t.Fatalf("XXE unpadded final group ParseAll = (%+v, %v)", members3, err)
	}
}
