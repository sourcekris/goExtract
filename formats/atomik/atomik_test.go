package atomik

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestATM5() []byte {
	// 6-byte literal-only Atomik 3.5 stream decoding to "ATOMIK".
	// Read backwards: picCount=0, reg=0x01 (bits: hasSpec=0, hasFreq=0, then 5x lit=0,
	// reload byte 0x00 for 6th lit=0), d3=0, size=0x0006, literals K,I,M,O,T,A.
	stream := []byte{'A', 0x00, 'T', 'O', 'M', 'I', 'K', 6, 0, 0, 0x01, 0}
	out := make([]byte, headerLen+len(stream))
	copy(out[0:4], "ATM5")
	binary.BigEndian.PutUint32(out[4:8], 6)
	binary.BigEndian.PutUint32(out[8:12], uint32(len(stream)))
	copy(out[12:], stream)
	return out
}

func TestAtomikRoundTrip(t *testing.T) {
	f := New()
	data := buildTestATM5()
	r := bytes.NewReader(data)
	size := int64(len(data))

	if pr := f.Probe(r, size); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	entries, err := f.List(r, size, format.ExtractOptions{OriginalName: "demo.atm"})
	if err != nil || len(entries) != 1 || entries[0].Name != "demo" {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, format.ExtractOptions{OriginalName: "demo.atm"}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["demo"]) != "ATOMIK" {
		t.Fatalf("got %q, want ATOMIK", sink.Files["demo"])
	}

	if pr := f.Probe(bytes.NewReader([]byte("ATM4\x00\x00\x00\x06\x00\x00\x00\x06123456")), 18); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("Probe(bad magic) = %+v, want None", pr)
	}
}
