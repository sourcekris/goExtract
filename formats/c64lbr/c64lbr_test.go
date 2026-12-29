package c64lbr

import (
	"bytes"
	"fmt"
	"io"
	"testing"

	"github.com/sourcekris/goExtract/pkg/format"
)

type memSink struct {
	files map[string][]byte
}

func (m *memSink) WriteEntry(e format.Entry, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.files[e.Name] = b
	return nil
}

func buildTestC64LBR() []byte {
	files := []struct {
		name string
		typ  string
		data []byte
	}{
		{"HELLO.PRG", "P", []byte{0x01, 0x08, 0x0B, 0x08, 0x0A, 0x00, 0x99, 0x22, 'H', 'I', 0x22, 0x00, 0x00, 0x00}},
		{"NOTES.SEQ", "S", []byte("COMMODORE 64 LBR TEST\r")},
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "DWB %d \r", len(files))
	for _, f := range files {
		fmt.Fprintf(&b, "%s\r%s\r %d \r", f.name, f.typ, len(f.data))
	}
	for _, f := range files {
		b.Write(f.data)
	}
	return b.Bytes()
}

func TestC64LBRRoundTrip(t *testing.T) {
	raw := buildTestC64LBR()
	f := &Format{}
	pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v", pr)
	}
	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("List len = %d, want 2", len(entries))
	}
	sink := &memSink{files: map[string][]byte{}}
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if string(sink.files["NOTES.SEQ"]) != "COMMODORE 64 LBR TEST\r" {
		t.Errorf("NOTES.SEQ = %q", sink.files["NOTES.SEQ"])
	}
	if len(sink.files["HELLO.PRG"]) != 14 {
		t.Errorf("HELLO.PRG len = %d, want 14", len(sink.files["HELLO.PRG"]))
	}

	// Verify 1K-XMODEM 0x1A/0x00 trailing padding (e.g. 757 bytes) is accepted.
	padded := append([]byte(nil), raw...)
	padded = append(padded, bytes.Repeat([]byte{0x1a}, 756)...)
	padded = append(padded, 0x00)
	if pr := f.Probe(bytes.NewReader(padded), int64(len(padded))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(padded) = %+v, want Exact", pr)
	}
	// Non-padding trailing garbage (> 512 bytes) must still be rejected.
	junk := append([]byte(nil), raw...)
	junk = append(junk, bytes.Repeat([]byte{'X'}, 700)...)
	if pr := f.Probe(bytes.NewReader(junk), int64(len(junk))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("Probe(junk) = %+v, want None", pr)
	}
}
