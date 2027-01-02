package zoo

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const goldenZOOB64 = "H4sIAEInzWEAA4vy91cw0jM0UHAsSs7ILEvVk2JguLP8yF8tBgaGa////2diYGQAA2aQKBNDCZBZCMTzgjWLQ68zgySAGKoGCAwYkAAXQ73gHwTXQVNZgyHK3x9iEqngTzMAsiZHV6wAAAA="

func TestZOOProbeListExtract(t *testing.T) {
	f := &Format{}
	if f.ID() != "zoo" || f.Headerless() {
		t.Fatalf("unexpected metadata: id=%q headerless=%v", f.ID(), f.Headerless())
	}

	raw := testutil.DecodeGzipBase64(t, goldenZOOB64)
	r := bytes.NewReader(raw)
	sz := int64(len(raw))

	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	entries, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil || len(entries) != 1 || entries[0].Name != "0" {
		t.Fatalf("List = (%+v, %v), want 1 entry '0'", entries, err)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if string(sink.Files["0"]) != "ZOO" {
		t.Fatalf("got %q, want %q", string(sink.Files["0"]), "ZOO")
	}
}

func TestZOONegativeAndCorrupt(t *testing.T) {
	f := &Format{}
	for _, bad := range [][]byte{
		nil,
		{},
		[]byte("ZOO 2.10 Archive.\x1a"),
		bytes.Repeat([]byte{'A'}, 40),
	} {
		if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
			t.Errorf("Probe(%q) = %+v, want None", bad, pr)
		}
	}

	raw := testutil.DecodeGzipBase64(t, goldenZOOB64)

	// Corrupt two's-complement zooMinus field (bytes 28..31) -> Probe must reject.
	badHdr := append([]byte(nil), raw...)
	badHdr[28] ^= 0xFF
	if pr := f.Probe(bytes.NewReader(badHdr), int64(len(badHdr))); pr.Confidence != format.ConfidenceNone {
		t.Errorf("corrupt zooMinus probed as %+v, want None", pr)
	}

	// Corrupt member payload byte -> Extract must fail CRC-16 check.
	firstPos := int(binary.LittleEndian.Uint32(raw[24:28]))
	dataPos := int(binary.LittleEndian.Uint32(raw[firstPos+10 : firstPos+14]))
	corrupt := append([]byte(nil), raw...)
	corrupt[dataPos] ^= 0xFF
	if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Errorf("expected error on corrupted ZOO member")
	}

	trunc := raw[:40]
	if pr := f.Probe(bytes.NewReader(trunc), int64(len(trunc))); pr.Confidence != format.ConfidenceNone {
		t.Errorf("truncated ZOO probed as %+v, want None", pr)
	}
}

func TestSembianceZOO(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "zoo")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("corpus not present: %v", err)
	}
	f := &Format{}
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
		if pr := f.Probe(r, int64(len(data))); pr.Confidence == format.ConfidenceNone {
			t.Errorf("%s: Probe=none", de.Name())
			continue
		}
		sink := testutil.NewMemorySink()
		if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
			t.Errorf("%s: Extract: %v", de.Name(), err)
			continue
		}
		if len(sink.Files) == 0 {
			t.Errorf("%s: 0 files extracted", de.Name())
			continue
		}
		ok++
	}
	t.Logf("extracted %d/%d zoo samples", ok, len(entries))
}
