package msa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestMSA() ([]byte, []byte) {
	// 1 sector per track (512 bytes), 1 side, tracks 0..1 (2 tracks = 1024 bytes).
	trk0 := bytes.Repeat([]byte{'A'}, 512)
	trk1 := make([]byte, 512)
	for i := range trk1 {
		trk1[i] = byte(i & 0xff)
	}
	// Track 0 encoded with 0xE5 RLE: [0xE5, 'A', hi(512), lo(512)] (4 bytes).
	trk0RLE := []byte{0xe5, 'A', 0x02, 0x00}
	// Track 1 stored raw (512 bytes == trackBytes).

	var buf bytes.Buffer
	buf.Write([]byte{0x0e, 0x0f})
	_ = binary.Write(&buf, binary.BigEndian, uint16(1)) // spt
	_ = binary.Write(&buf, binary.BigEndian, uint16(0)) // sides-1 (1 side)
	_ = binary.Write(&buf, binary.BigEndian, uint16(0)) // startTrack
	_ = binary.Write(&buf, binary.BigEndian, uint16(1)) // endTrack
	_ = binary.Write(&buf, binary.BigEndian, uint16(len(trk0RLE)))
	buf.Write(trk0RLE)
	_ = binary.Write(&buf, binary.BigEndian, uint16(len(trk1)))
	buf.Write(trk1)

	want := append(append([]byte(nil), trk0...), trk1...)
	return buf.Bytes(), want
}

func TestMSAProbeListExtract(t *testing.T) {
	data, want := buildTestMSA()
	f := New()
	r := bytes.NewReader(data)
	sz := int64(len(data))

	pr := f.Probe(r, sz)
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want ConfidenceExact", pr)
	}
	opts := format.ExtractOptions{OriginalName: "disk.msa"}
	entries, err := f.List(r, sz, opts)
	if err != nil || len(entries) != 1 || entries[0].Name != "disk.st" || entries[0].Size != int64(len(want)) {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, opts); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["disk.st"], want) {
		t.Fatalf("extracted disk.st mismatch (got %d bytes, want %d)", len(sink.Files["disk.st"]), len(want))
	}

	// Reject garbage / truncated data.
	if p := f.Probe(bytes.NewReader(data[:12]), 12); p.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone on truncated MSA, got %+v", p)
	}
	if p := f.Probe(bytes.NewReader([]byte("not an msa file!")), 16); p.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone on invalid magic, got %+v", p)
	}
}
