package cpz

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const goldenCPZB64 = "H4sIAHFIzWEAA2NkYGB4bXh5rin/jD0GDBsYPq0TeeSznmH2wV+xTMxAORCeF7yu2TkgCgC/LQRMKwAAAA=="

func TestCPZProbeListExtract(t *testing.T) {
	f := &Format{}
	if f.ID() != "cpz" || f.Headerless() {
		t.Fatalf("unexpected metadata: id=%q headerless=%v", f.ID(), f.Headerless())
	}

	raw := testutil.DecodeGzipBase64(t, goldenCPZB64)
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
	if string(sink.Files["0"]) != "CPZ" {
		t.Fatalf("got %q, want %q", string(sink.Files["0"]), "CPZ")
	}

	// Corrupt header CRC -> Probe must reject.
	corrupt := append([]byte(nil), raw...)
	corrupt[4] ^= 0xFF
	if pr := f.Probe(bytes.NewReader(corrupt), int64(len(corrupt))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("corrupt CPZ falsely probed as %+v", pr)
	}
}

func TestSembianceCPZ(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "cpShrink")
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
	t.Logf("extracted %d/%d cpShrink samples", ok, len(entries))
}
