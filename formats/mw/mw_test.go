package mw

import (
	"bytes"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const goldenMWB64 = "H4sIAE5Y0GEAA/Nd59MZtNRDUNeVAQDGhD51CwAAAA=="

func TestMWHeaderlessListExtract(t *testing.T) {
	f := &Format{}
	if f.ID() != "mw" || !f.Headerless() {
		t.Fatalf("unexpected metadata: id=%q headerless=%v", f.ID(), f.Headerless())
	}

	raw := testutil.DecodeGzipBase64(t, goldenMWB64)
	r := bytes.NewReader(raw)
	sz := int64(len(raw))

	// Headerless format must never claim content-based Probe matches.
	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("headerless Probe = %+v, want None", pr)
	}

	opts := format.ExtractOptions{OriginalName: "sample.mw"}
	entries, err := f.List(r, sz, opts)
	if err != nil || len(entries) != 1 || entries[0].Name != "sample" {
		t.Fatalf("List = (%+v, %v), want 1 entry 'sample'", entries, err)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, opts); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if string(sink.Files["sample"]) != "MWSQUEEZE" {
		t.Fatalf("got %q, want %q", string(sink.Files["sample"]), "MWSQUEEZE")
	}

	// Empty input should fail cleanly without panic.
	_ = f.Extract(bytes.NewReader(nil), 0, testutil.NewMemorySink(), opts)
}
