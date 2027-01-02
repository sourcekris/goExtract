package alz

import (
	"bytes"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const goldenALZB64 = "H4sIAPdRzGEAA3P0iWLkYmBgcALSjAwKrXJzgxUYmBj253dEsjOwMhgUf+n8xMPA4AyUZoACIJsJAPUf+dQ3AAAA"

func TestALZProbeListExtract(t *testing.T) {
	f := &Format{}
	if f.ID() != "alz" || f.Headerless() {
		t.Fatalf("unexpected metadata: id=%q headerless=%v", f.ID(), f.Headerless())
	}

	raw := testutil.DecodeGzipBase64(t, goldenALZB64)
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
	if string(sink.Files["0"]) != "ALZIP" {
		t.Fatalf("got %q, want %q", string(sink.Files["0"]), "ALZIP")
	}
}

func TestALZNegativeAndCorrupt(t *testing.T) {
	f := &Format{}
	for _, bad := range [][]byte{nil, {}, []byte("ALZ\x02"), []byte("not an alz file")} {
		if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
			t.Errorf("Probe(%q) = %+v, want None", bad, pr)
		}
	}

	// Corrupt payload byte must fail CRC-32 verification.
	raw := testutil.DecodeGzipBase64(t, goldenALZB64)
	corrupt := append([]byte(nil), raw...)
	corrupt[len(corrupt)-18] ^= 0xFF
	if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected error on corrupted ALZ archive")
	}
}
