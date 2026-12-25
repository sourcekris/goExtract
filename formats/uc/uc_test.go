package uc_test

import (
	"bytes"
	"testing"

	"github.com/sourcekris/goExtract/formats/uc"
	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func TestUC2GoldenFixture(t *testing.T) {
	data := testutil.DecodeGzipBase64(t, "H4sIAK2d2WEC/wt1NpJKYWBgsDiyiZGBEcgwBuJfBxhOM5xgYDiwod6+4R6Dw8Klr+xuWL1h/P5YYAEDGDCD1R7aqMvFfHF1isKkY9KnbZ8bs6ZW8vSmmvB0PutsMhP+apEWc8x688c5nO0bTSZJsk1lfZ+u4BCKbCEAXwZkzX4AAAA=")
	f := &uc.Format{}
	r := bytes.NewReader(data)
	sz := int64(len(data))

	pr := f.Probe(r, sz)
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(UC2) = %+v, want Exact", pr)
	}

	entries, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List(UC2) error: %v", err)
	}
	if len(entries) != 1 || entries[0].Name != "0" || entries[0].Size != 2 {
		t.Fatalf("unexpected List entries: %+v", entries)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(UC2) error: %v", err)
	}
	if got := string(sink.Files["0"]); got != "UC" {
		t.Fatalf("Extract(UC2) '0' = %q, want %q", got, "UC")
	}
}

func TestUC2TruncationSafetyAndBadHeader(t *testing.T) {
	f := &uc.Format{}
	data := testutil.DecodeGzipBase64(t, "H4sIAK2d2WEC/wt1NpJKYWBgsDiyiZGBEcgwBuJfBxhOM5xgYDiwod6+4R6Dw8Klr+xuWL1h/P5YYAEDGDCD1R7aqMvFfHF1isKkY9KnbZ8bs6ZW8vSmmvB0PutsMhP+apEWc8x688c5nO0bTSZJsk1lfZ+u4BCKbCEAXwZkzX4AAAA=")

	for i := 0; i < len(data); i++ {
		tr := bytes.NewReader(data[:i])
		_ = f.Probe(tr, int64(i))
		_ = f.Extract(tr, int64(i), testutil.NewMemorySink(), format.ExtractOptions{})
	}

	// Corrupt componentLength2 check must reject Probe.
	bad := append([]byte(nil), data...)
	bad[8] ^= 0xff
	if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone on corrupted componentLength2, got %+v", pr)
	}
}
