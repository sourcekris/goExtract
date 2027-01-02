package nsk

import (
	"bytes"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const goldenNSKB64 = "H4sIABnc1mEC//ML9uZgYGBQcNipFsIMZDAaMLDN8Ynk+sEOAEadnJUaAAAA"

func TestNSKProbeListExtract(t *testing.T) {
	f := &Format{}
	if f.ID() != "nsk" || f.Headerless() {
		t.Fatalf("unexpected metadata: id=%q headerless=%v", f.ID(), f.Headerless())
	}

	raw := testutil.DecodeGzipBase64(t, goldenNSKB64)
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
	if string(sink.Files["0"]) != "NSK" {
		t.Fatalf("got %q, want %q", string(sink.Files["0"]), "NSK")
	}
}

func TestNSKNegativeAndTruncated(t *testing.T) {
	f := &Format{}
	for _, bad := range [][]byte{
		nil,
		{},
		[]byte("NSK"),
		[]byte("NSK01234567890123456789"),
		[]byte("not an nsk archive at all"),
	} {
		if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
			t.Errorf("Probe(%q) = %+v, want None", bad, pr)
		}
	}

	raw := testutil.DecodeGzipBase64(t, goldenNSKB64)
	trunc := raw[:len(raw)-1]
	if pr := f.Probe(bytes.NewReader(trunc), int64(len(trunc))); pr.Confidence != format.ConfidenceNone {
		t.Errorf("truncated NSK probed as %+v, want None", pr)
	}
	if err := f.Extract(bytes.NewReader(trunc), int64(len(trunc)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Errorf("expected error on truncated NSK archive")
	}

	// Corrupt DCL header byte (first payload byte: literal flag / dict size) must fail decode.
	corrupt := append([]byte(nil), raw...)
	corrupt[len(corrupt)-1] ^= 0xFF
	if len(raw) > 18 {
		corrupt[18] = 0xFF // invalid DCL literal mode (>1)
	}
	if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Errorf("expected error on corrupted DCL payload")
	}
}
