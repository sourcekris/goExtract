package pc64

import (
	"bytes"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestPC64(name string, relLen byte, payload []byte) []byte {
	var hdr [headerSize]byte
	copy(hdr[0:8], magic)
	copy(hdr[8:24], name)
	hdr[25] = relLen
	return append(hdr[:], payload...)
}

func TestPC64ProbeListExtract(t *testing.T) {
	payload := []byte{0x01, 0x08, 0x0b, 0x08, 0x0a, 0x00, 0x99, '"', 'H', 'I', '"', 0x00, 0x00, 0x00}
	data := buildTestPC64("MY GAME", 0, payload)

	f := New()
	r := bytes.NewReader(data)
	sz := int64(len(data))

	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want ConfidenceExact", pr)
	}
	opts := format.ExtractOptions{OriginalName: "mygame.p00"}
	entries, err := f.List(r, sz, opts)
	if err != nil || len(entries) != 1 || entries[0].Name != "MY GAME.prg" || entries[0].Size != int64(len(payload)) {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, opts); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["MY GAME.prg"], payload) {
		t.Fatalf("extracted payload mismatch")
	}

	// Reject non-NUL byte 24 or empty payload.
	bad := append([]byte(nil), data...)
	bad[24] = 'X'
	if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone when byte 24 != 0, got %+v", pr)
	}
	if pr := f.Probe(bytes.NewReader(data[:headerSize]), headerSize); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone on empty payload, got %+v", pr)
	}
}
