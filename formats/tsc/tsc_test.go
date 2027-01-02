package tsc

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const goldenTSCB64 = "H4sIABtg2mEC/0uNFe7hYGRmYGQAAiFuBgjQDHGsZGBgNGBgYFvhI/lpCWfIAXsAJvBWUCoAAAA="

func TestTSCProbeListExtract(t *testing.T) {
	f := &Format{}
	if f.ID() != "tsc" || f.Headerless() {
		t.Fatalf("unexpected metadata: id=%q headerless=%v", f.ID(), f.Headerless())
	}

	raw := testutil.DecodeGzipBase64(t, goldenTSCB64)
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
	if string(sink.Files["0"]) != "TSCOMP" {
		t.Fatalf("got %q, want %q", string(sink.Files["0"]), "TSCOMP")
	}
}

func TestTSCNegativeAndTruncated(t *testing.T) {
	f := &Format{}
	for _, bad := range [][]byte{
		nil,
		{},
		{0x65, 0x5d, 0x13, 0x8c, 0x08, 0x01},
		[]byte("not a tscomp archive at all 0123456789"),
	} {
		if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
			t.Errorf("Probe(%x) = %+v, want None", bad, pr)
		}
	}

	raw := testutil.DecodeGzipBase64(t, goldenTSCB64)
	trunc := raw[:len(raw)-1]
	if pr := f.Probe(bytes.NewReader(trunc), int64(len(trunc))); pr.Confidence != format.ConfidenceNone {
		t.Errorf("truncated TSC probed as %+v, want None", pr)
	}
	if err := f.Extract(bytes.NewReader(trunc), int64(len(trunc)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Errorf("expected error on truncated TSC archive")
	}

	// Corrupt DCL header byte (first payload byte after 13B hdr + 16B meta + 1B name + 1B nul = offset 31).
	corrupt := append([]byte(nil), raw...)
	if len(corrupt) > 31 {
		corrupt[31] = 0xFF
	}
	if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Errorf("expected error on corrupted DCL payload")
	}
}

func TestSembianceTSC(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "tscomp")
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
	t.Logf("extracted %d/%d tscomp samples", ok, len(entries))
}
