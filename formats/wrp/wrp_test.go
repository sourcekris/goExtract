package wrp

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestWRP() ([]byte, []byte) {
	// Single stored track (cyl 0, TOP) + an info comment block (0xFFFF).
	trackData := make([]byte, fullTrackBytes)
	for i := 0; i < rawTrackBytes; i++ {
		trackData[i] = byte((i * 7) & 0xff)
	}
	comment := []byte("Warp test comment")

	writeBlk := func(buf *bytes.Buffer, trk uint16, side string, algo byte, payload []byte) {
		var hdr [trackHeaderSize]byte
		copy(hdr[0:10], warpMagic)
		binary.BigEndian.PutUint16(hdr[10:12], trk)
		copy(hdr[12:16], side)
		hdr[19] = algo
		binary.BigEndian.PutUint16(hdr[20:22], crc16.ChecksumARC(payload))
		binary.BigEndian.PutUint32(hdr[22:26], uint32(len(payload)))
		buf.Write(hdr[:])
		buf.Write(payload)
	}

	var buf bytes.Buffer
	writeBlk(&buf, 0xffff, "INFO", 0, comment)
	writeBlk(&buf, 0, "TOP\x00", 0, trackData)

	want := make([]byte, diskBytes)
	copy(want[0:rawTrackBytes], trackData[0:rawTrackBytes])
	return buf.Bytes(), want
}

func TestWRPProbeListExtract(t *testing.T) {
	data, want := buildTestWRP()
	f := New()
	r := bytes.NewReader(data)
	sz := int64(len(data))

	pr := f.Probe(r, sz)
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want ConfidenceExact", pr)
	}
	opts := format.ExtractOptions{OriginalName: "game.wrp"}
	entries, err := f.List(r, sz, opts)
	if err != nil || len(entries) != 1 || entries[0].Name != "game.adf" || entries[0].Size != diskBytes {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, opts); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["game.adf"], want) {
		t.Fatalf("extracted game.adf mismatch")
	}

	// Corrupt CRC must fail Extract.
	bad := append([]byte(nil), data...)
	bad[len(bad)-1] ^= 0xff
	if err := f.Extract(bytes.NewReader(bad), int64(len(bad)), testutil.NewMemorySink(), opts); err == nil {
		t.Fatal("expected CRC error on corrupted WRP track")
	}
}
