package sar

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const goldenSARB64 = "H4sIAF8q2WEC/5NeoeDjYaDAzMDAAMIgoMDIZKDnuEeBgSHYMYgBAMOijNEhAAAA"

func TestSARProbeListExtract(t *testing.T) {
	f := &Format{}
	if f.ID() != "sar" || f.Headerless() {
		t.Fatalf("unexpected metadata: id=%q headerless=%v", f.ID(), f.Headerless())
	}

	raw := testutil.DecodeGzipBase64(t, goldenSARB64)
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
	if string(sink.Files["0"]) != "SAR" {
		t.Fatalf("got %q, want %q", string(sink.Files["0"]), "SAR")
	}
}

func TestSARNegativeAndCorrupt(t *testing.T) {
	f := &Format{}
	for _, bad := range [][]byte{
		nil,
		{},
		[]byte("not a sar archive"),
		[]byte("\x15\x00-lh5-01234567890123456789"),
	} {
		if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
			t.Errorf("Probe(%q) = %+v, want None", bad, pr)
		}
	}

	raw := testutil.DecodeGzipBase64(t, goldenSARB64)
	corrupt := append([]byte(nil), raw...)
	corrupt[len(corrupt)-2] ^= 0xFF
	if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Errorf("expected error on corrupted SAR archive")
	}

	trunc := raw[:len(raw)-4]
	if err := f.Extract(bytes.NewReader(trunc), int64(len(trunc)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Errorf("expected error on truncated SAR archive")
	}
}

func TestSembianceSAR(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "streamlineDesignSAR")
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
	t.Logf("extracted %d/%d streamlineDesignSAR samples", ok, len(entries))
}
