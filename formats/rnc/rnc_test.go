package rnc

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestRNC2() []byte {
	want := []byte("RNC2C2")
	packed := []byte{0x03, 'R', 'N', 'C', '2', 0x78, 0x01, 0x00}
	out := make([]byte, 18+len(packed))
	copy(out[0:4], "RNC\x02")
	binary.BigEndian.PutUint32(out[4:8], uint32(len(want)))
	binary.BigEndian.PutUint32(out[8:12], uint32(len(packed)))
	binary.BigEndian.PutUint16(out[12:14], crc16.ChecksumARC(want))
	binary.BigEndian.PutUint16(out[14:16], crc16.ChecksumARC(packed))
	out[17] = 1
	copy(out[18:], packed)
	return out
}

func TestRNCRoundTrip(t *testing.T) {
	f := New()
	data := buildTestRNC2()
	r := bytes.NewReader(data)
	size := int64(len(data))

	if pr := f.Probe(r, size); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	entries, err := f.List(r, size, format.ExtractOptions{OriginalName: "level.rnc"})
	if err != nil || len(entries) != 1 || entries[0].Name != "level" {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, format.ExtractOptions{OriginalName: "level.rnc"}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["level"]) != "RNC2C2" {
		t.Fatalf("got %q, want RNC2C2", sink.Files["level"])
	}

	if pr := f.Probe(bytes.NewReader([]byte("RNC\x00\x00\x00\x00\x04TEST")), 12); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("Probe(RNC0 standalone) = %+v, want None", pr)
	}
}
