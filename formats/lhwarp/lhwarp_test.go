package lhwarp

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestLhWarp() ([]byte, []byte) {
	// LhWarp v1.3, cylinder 0 only, methodStored (1), sector 0 present (mask = 1).
	secData := make([]byte, blockWithLbl)
	for i := 0; i < sectorSize; i++ {
		secData[i] = byte((i * 13) & 0xff)
	}
	crc := crc32NoInit(secData)

	var head [20]byte
	head[0] = 1 // ver
	head[1] = 3 // rev1 (v1.3 -> 20-byte header with filesize)
	head[2] = 0 // rev2
	binary.BigEndian.PutUint16(head[4:6], 0) // lowCyl
	binary.BigEndian.PutUint16(head[6:8], 0) // highCyl
	totalSize := uint32(20 + 20 + len(secData))
	binary.BigEndian.PutUint32(head[16:20], totalSize)

	var eh [20]byte
	eh[0] = methodStored
	eh[4] = 0x01 // mask bit 0 (sector 0)
	binary.BigEndian.PutUint32(eh[8:12], uint32(len(secData)))
	binary.BigEndian.PutUint32(eh[12:16], uint32(len(secData)))
	binary.BigEndian.PutUint32(eh[16:20], crc)

	var buf bytes.Buffer
	buf.Write(head[:])
	buf.Write(eh[:])
	buf.Write(secData)

	want := make([]byte, rawCylBytes)
	copy(want[0:sectorSize], secData[0:sectorSize])
	return buf.Bytes(), want
}

func TestLhWarpProbeListExtract(t *testing.T) {
	data, want := buildTestLhWarp()
	f := New()
	r := bytes.NewReader(data)
	sz := int64(len(data))

	pr := f.Probe(r, sz)
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want ConfidenceExact", pr)
	}
	opts := format.ExtractOptions{OriginalName: "wb.lhw"}
	entries, err := f.List(r, sz, opts)
	if err != nil || len(entries) != 1 || entries[0].Name != "wb.adf" || entries[0].Size != rawCylBytes {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, opts); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["wb.adf"], want) {
		t.Fatalf("extracted wb.adf mismatch")
	}

	// Corrupt sector payload must fail CRC-32 check.
	bad := append([]byte(nil), data...)
	bad[40] ^= 0x55
	if err := f.Extract(bytes.NewReader(bad), int64(len(bad)), testutil.NewMemorySink(), opts); err == nil {
		t.Fatal("expected CRC-32 error on corrupted LhWarp cylinder")
	}

	// Reject random header.
	if p := f.Probe(bytes.NewReader(bytes.Repeat([]byte{'X'}, 64)), 64); p.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone on garbage input, got %+v", p)
	}
}
