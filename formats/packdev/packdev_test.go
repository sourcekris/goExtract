package packdev

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestPackDev() ([]byte, []byte) {
	// 2 blocks of 512 bytes each (1 track of 2 sectors), raw mode (xpkPacker = 0, knownFS = 0).
	blk0 := bytes.Repeat([]byte("PACKDEV0"), 64)
	blk1 := bytes.Repeat([]byte("PACKDEV1"), 64)

	var hdr [newHeadSize]byte
	copy(hdr[0:4], "PKD\x13")
	binary.BigEndian.PutUint32(hdr[4:8], 2)     // blockNum
	binary.BigEndian.PutUint32(hdr[8:12], 512)  // blockSize
	binary.BigEndian.PutUint32(hdr[12:16], 0)   // reserved
	binary.BigEndian.PutUint32(hdr[16:20], 1024) // trackLength (2 sectors)

	var buf bytes.Buffer
	buf.Write(hdr[:])
	buf.Write(blk0)
	buf.Write(blk1)
	buf.Write(make([]byte, 2*labelSize)) // sector labels for the 2 sectors

	want := append(append([]byte(nil), blk0...), blk1...)
	return buf.Bytes(), want
}

func TestPackDevProbeListExtract(t *testing.T) {
	data, want := buildTestPackDev()
	f := New()
	r := bytes.NewReader(data)
	sz := int64(len(data))

	pr := f.Probe(r, sz)
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want ConfidenceExact", pr)
	}
	opts := format.ExtractOptions{OriginalName: "floppy.dsq"}
	entries, err := f.List(r, sz, opts)
	if err != nil || len(entries) != 1 || entries[0].Name != "floppy.adf" || entries[0].Size != int64(len(want)) {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, opts); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["floppy.adf"], want) {
		t.Fatalf("extracted floppy.adf mismatch")
	}

	// Reject invalid magic / truncated header.
	if p := f.Probe(bytes.NewReader(data[:20]), 20); p.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone on short file, got %+v", p)
	}
	if p := f.Probe(bytes.NewReader([]byte("NOPE1234567890123456789012345678901234567890123456789012")), 56); p.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone on invalid magic, got %+v", p)
	}
}
