package packice

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestICE2() []byte {
	// v2.31+ ("ICE!") decoding 4 literals "ICE!":
	// anchor 0xE8 = 1110_1000 -> bits 1 (lit flag), 1 (cascade 0 max), 10 (val 2 -> litLen=3+1=4).
	// BackwardInput reads stream[3..0] -> '!','E','C','I' into BackwardOutput -> "ICE!".
	stream := []byte{'I', 'C', 'E', '!', 0xe8}
	out := make([]byte, 12+len(stream))
	copy(out[0:4], "ICE!")
	binary.BigEndian.PutUint32(out[4:8], uint32(len(out)))
	binary.BigEndian.PutUint32(out[8:12], 4)
	copy(out[12:], stream)
	return out
}

func TestPackIceRoundTrip(t *testing.T) {
	f := New()
	data := buildTestICE2()
	r := bytes.NewReader(data)
	size := int64(len(data))

	if pr := f.Probe(r, size); pr.Confidence != format.ConfidenceExact || pr.Variant != "v2.31+" {
		t.Fatalf("Probe = %+v, want Exact v2.31+", pr)
	}
	entries, err := f.List(r, size, format.ExtractOptions{OriginalName: "pic.ice"})
	if err != nil || len(entries) != 1 || entries[0].Name != "pic" {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, format.ExtractOptions{OriginalName: "pic.ice"}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["pic"]) != "ICE!" {
		t.Fatalf("got %q, want ICE!", sink.Files["pic"])
	}

	if pr := f.Probe(bytes.NewReader([]byte("NOPE\x00\x00\x00\x10\x00\x00\x00\x041234")), 16); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("Probe(bad) = %+v, want None", pr)
	}
}
