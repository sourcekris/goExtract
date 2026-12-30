package packfire

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestFIRE() []byte {
	// 5-byte literal-only Pack-Fire stream decoding to "FIRE!":
	// d7=0xF2 (bits: 1=lit, 1=multi, 11=max(3), 00=0 -> count=0+4+1=5, sentinel 1),
	// followed backwards by '!','E','R','I','F'.
	stream := []byte{'F', 'I', 'R', 'E', '!', 0xf2}
	out := make([]byte, headerLen+len(stream))
	copy(out[0:4], "FIRE")
	binary.BigEndian.PutUint32(out[4:8], uint32(len(out)))
	binary.BigEndian.PutUint32(out[8:12], 5)
	copy(out[12:], stream)
	return out
}

func TestPackFireRoundTrip(t *testing.T) {
	f := New()
	data := buildTestFIRE()
	r := bytes.NewReader(data)
	size := int64(len(data))

	if pr := f.Probe(r, size); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	entries, err := f.List(r, size, format.ExtractOptions{OriginalName: "game.fire"})
	if err != nil || len(entries) != 1 || entries[0].Name != "game" {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, format.ExtractOptions{OriginalName: "game.fire"}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["game"]) != "FIRE!" {
		t.Fatalf("got %q, want FIRE!", sink.Files["game"])
	}

	if pr := f.Probe(bytes.NewReader([]byte("NOPE\x00\x00\x00\x10\x00\x00\x00\x051234")), 16); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("Probe(bad) = %+v, want None", pr)
	}
}
