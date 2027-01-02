package pma

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const goldenPMAB64 = "H4sIAA35z2EAA5NYqFuQa6QryMDA0MAAAQoMTAZ6MaffLBACc3cwKBRk8mY/YWAAAGlwX0gsAAAA"

func TestPMAProbeListExtract(t *testing.T) {
	f := &Format{}
	if f.ID() != "pma" || f.Headerless() {
		t.Fatalf("unexpected metadata: id=%q headerless=%v", f.ID(), f.Headerless())
	}

	raw := testutil.DecodeGzipBase64(t, goldenPMAB64)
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
	want := "PMARC" + string(bytes.Repeat([]byte{0x1a}, 123))
	if string(sink.Files["0"]) != want {
		t.Fatalf("got %d bytes (%q...), want %d bytes", len(sink.Files["0"]), string(sink.Files["0"][:min(10, len(sink.Files["0"]))]), len(want))
	}
}

func TestPMANegativeAndCorrupt(t *testing.T) {
	f := &Format{}
	for _, bad := range [][]byte{
		nil,
		{},
		[]byte("not a pma archive"),
		[]byte("\x15\x00-lh5-01234567890123456789"),
	} {
		if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
			t.Errorf("Probe(%q) = %+v, want None", bad, pr)
		}
	}

	// Corrupt CRC/payload must fail Extract.
	raw := testutil.DecodeGzipBase64(t, goldenPMAB64)
	corrupt := append([]byte(nil), raw...)
	corrupt[len(corrupt)-2] ^= 0xFF
	if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Errorf("expected error on corrupted PMA archive")
	}

	trunc := raw[:len(raw)-5]
	if err := f.Extract(bytes.NewReader(trunc), int64(len(trunc)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Errorf("expected error on truncated PMA archive")
	}
}

func TestSembiancePMA(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "pma")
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
	t.Logf("extracted %d/%d pma samples", ok, len(entries))
}
