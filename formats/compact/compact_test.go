package compact

import (
	"bytes"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func TestCompactRoundTrip(t *testing.T) {
	// Valid 4BSD compact stream encoding "AAA":
	// Magic 0xFF 0x1F, first byte 'A' (0x41), then bits 1 (A), 1 (A), 1,1 (EOF) -> 0xF0.
	data := []byte{0xff, 0x1f, 'A', 0xf0}
	f := New()
	r := bytes.NewReader(data)
	size := int64(len(data))

	if pr := f.Probe(r, size); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}

	opts := format.ExtractOptions{OriginalName: "notes.txt.C"}
	entries, err := f.List(r, size, opts)
	if err != nil || len(entries) != 1 || entries[0].Name != "notes.txt" || entries[0].Size != 3 {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, opts); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["notes.txt"]) != "AAA" {
		t.Fatalf("extracted = %q, want AAA", sink.Files["notes.txt"])
	}
}

func TestCompactNegativeProbe(t *testing.T) {
	f := New()
	for _, bad := range [][]byte{
		{0x1f, 0xff, 'A', 0xf0},       // wrong endianness
		{0xff, 0x1f, 'A', 0xf0, 0x00}, // trailing unconsumed byte
		{0xff, 0x1f},                  // too short
	} {
		if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
			t.Errorf("Probe(%x) = %+v, want None", bad, pr)
		}
	}
}
