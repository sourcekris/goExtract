package lzs

import (
	"bytes"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const goldenLZSB64 = "H4sIABGW1mEC/xN31M2pMtFlZmBgAOG0iWohCgyMBru9fKKCGQAqQkHxHQAAAA=="

func TestLZSProbeListExtract(t *testing.T) {
	f := &Format{}
	if f.ID() != "lzs" || f.Headerless() {
		t.Fatalf("unexpected metadata: id=%q headerless=%v", f.ID(), f.Headerless())
	}

	raw := testutil.DecodeGzipBase64(t, goldenLZSB64)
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
	if string(sink.Files["0"]) != "LZS" {
		t.Fatalf("got %q, want %q", string(sink.Files["0"]), "LZS")
	}

	for _, bad := range [][]byte{nil, []byte("not lzs"), raw[:10]} {
		if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
			t.Errorf("Probe(%x) = %+v, want None", bad, pr)
		}
	}
}
