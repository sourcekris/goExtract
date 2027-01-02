package jfx1_test

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/formats/jfx1"
	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildSyntheticJFX1(origLen uint32, cmpr []byte) []byte {
	var buf bytes.Buffer
	buf.WriteString("JFX1")
	binary.Write(&buf, binary.LittleEndian, origLen)
	binary.Write(&buf, binary.LittleEndian, uint32(len(cmpr)))
	buf.Write(cmpr)
	return buf.Bytes()
}

func TestSyntheticJFX1(t *testing.T) {
	raw := buildSyntheticJFX1(0, nil)
	f := jfx1.New()
	if res := f.Probe(bytes.NewReader(raw), int64(len(raw))); res.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %v, want exact", res.Confidence)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{OriginalName: "demo.jfx"}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if _, ok := sink.Files["demo"]; !ok || len(sink.Files) != 1 {
		t.Fatalf("unexpected output: %v", sink.Files)
	}

	jpk := append(raw, make([]byte, 80)...)
	copy(jpk[len(jpk)-12:len(jpk)-8], "JPK1")
	if res := f.Probe(bytes.NewReader(jpk), int64(len(jpk))); res.Confidence != format.ConfidenceNone {
		t.Fatalf("JPK1 aggregate falsely probed as %v", res.Confidence)
	}
}

func TestSembianceJFX1(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "bloodLaceCompressed")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("corpus not present: %v", err)
	}
	f := jfx1.New()
	ok := 0
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, de.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", de.Name(), err)
		}
		r := bytes.NewReader(data)
		if res := f.Probe(r, int64(len(data))); res.Confidence == format.ConfidenceNone {
			t.Errorf("%s: Probe=none", de.Name())
			continue
		}
		sink := testutil.NewMemorySink()
		if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{OriginalName: de.Name()}); err != nil {
			t.Errorf("%s: Extract: %v", de.Name(), err)
			continue
		}
		if len(sink.Files) != 1 {
			t.Errorf("%s: extracted %d files, want 1", de.Name(), len(sink.Files))
			continue
		}
		ok++
	}
	t.Logf("extracted %d/%d bloodLaceCompressed samples", ok, len(entries))
}
