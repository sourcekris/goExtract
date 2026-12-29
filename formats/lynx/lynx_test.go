package lynx

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestLynx(files []struct {
	name string
	typ  byte
	data []byte
}) []byte {
	basicStub := []byte{
		0x01, 0x08, 0x5b, 0x08, 0x0a, 0x00, 0x99, '"',
		'U', 'S', 'E', ' ', 'L', 'Y', 'N', 'X', '"',
		0x00, 0x00, 0x00, 0x0d,
	}

	var dir bytes.Buffer
	dir.Write(basicStub)
	// Header fits easily in 1 sector (254 bytes).
	blkCount := 1
	fmt.Fprintf(&dir, " %d  *LYNX BY GOEXTRACT*\r %d \r", blkCount, len(files))
	for _, fl := range files {
		blocks := (len(fl.data) + sectorSize - 1) / sectorSize
		lastBytes := 0
		if len(fl.data) > 0 {
			if rem := len(fl.data) % sectorSize; rem != 0 {
				lastBytes = rem + 1
			} else {
				lastBytes = 255
			}
		}
		dir.WriteString(fl.name)
		// Pad name with PETSCII shifted space 0xA0 up to 16 chars
		for i := len(fl.name); i < 16; i++ {
			dir.WriteByte(0xA0)
		}
		fmt.Fprintf(&dir, "\r %d\r%c\r %d \r", blocks, fl.typ, lastBytes)
	}
	for dir.Len() < blkCount*sectorSize {
		dir.WriteByte(0x00)
	}

	var out bytes.Buffer
	out.Write(dir.Bytes())
	for _, fl := range files {
		out.Write(fl.data)
		if rem := len(fl.data) % sectorSize; rem != 0 {
			out.Write(make([]byte, sectorSize-rem))
		}
	}
	return out.Bytes()
}

func TestLynxMultiFile(t *testing.T) {
	f1 := []byte{0x01, 0x08, 0x0B, 0x08, 0x0A, 0x00, 0x99, '"', 'H', 'I', '"', 0, 0, 0}
	f2 := bytes.Repeat([]byte("COMMODORE 64 LYNX SECTOR TEST! "), 15) // > 254 bytes (2 blocks)

	raw := buildTestLynx([]struct {
		name string
		typ  byte
		data []byte
	}{
		{name: "HELLO.PRG", typ: 'P', data: f1},
		{name: "README.SEQ", typ: 'S', data: f2},
	})

	f := &Format{}
	pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}

	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List error: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("len(entries) = %d, want 2", len(entries))
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if !bytes.Equal(sink.Files["HELLO.PRG"], f1) {
		t.Fatalf("HELLO.PRG mismatch")
	}
	if !bytes.Equal(sink.Files["README.SEQ"], f2) {
		t.Fatalf("README.SEQ mismatch")
	}

	// Corrupt signature must fail Probe.
	bad := bytes.ReplaceAll(append([]byte(nil), raw...), []byte("LYNX"), []byte("NOPE"))
	if pr2 := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr2.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone for bad sig, got %v", pr2)
	}
}

func TestLynxSanitizesPathSeparatorsInPETSCII(t *testing.T) {
	payload := []byte("C64 GAME DATA")
	raw := buildTestLynx([]struct {
		name string
		typ  byte
		data []byte
	}{
		{name: "B.U.T.E. +6 /TBT", typ: 'P', data: payload},
	})
	f := &Format{}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	wantName := "B.U.T.E. +6 _TBT"
	if !bytes.Equal(sink.Files[wantName], payload) {
		t.Fatalf("expected sanitized entry %q, got keys %v", wantName, sink.Files)
	}
}

func TestLynxIXOmittedFinalLastBytes(t *testing.T) {
	// Simulate a LYNX IX archive where the final entry omits its last-block byte
	// count and leftover disk text sits in the directory block, while the file
	// ends cleanly before the full final 254-byte sector.
	basicStub := []byte{
		0x01, 0x08, 0x5b, 0x08, 0x0a, 0x00, 0x99, '"', 'L', 'Y', 'N', 'X', '"',
		0x00, 0x00, 0x00, 0x0d,
	}
	var dir bytes.Buffer
	dir.Write(basicStub)
	dir.WriteString(" 1   LYNX IX  BY WILL CORLEY\r 1 \rREAD.ME\r 2 \rS\rleftover disk text\r")
	for dir.Len() < sectorSize {
		dir.WriteByte(0x00)
	}
	payload := bytes.Repeat([]byte("LYNX-IX!"), 40) // 320 bytes: > 1 sector (254), < 2 sectors (508)
	raw := append(dir.Bytes(), payload...)

	f := &Format{}
	if pr := f.Probe(bytes.NewReader(raw), int64(len(raw))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(LYNX IX) = %+v", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(LYNX IX) error: %v", err)
	}
	if !bytes.Equal(sink.Files["READ.ME"], payload) {
		t.Fatalf("LYNX IX payload len=%d, want %d", len(sink.Files["READ.ME"]), len(payload))
	}
}
