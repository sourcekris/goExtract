package dms

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestDMS() ([]byte, []byte) {
	// DD disk image with track 0 stored uncompressed (mode 0) and track 1 RLE (mode 1).
	const trackSize = 11264
	trk0 := make([]byte, trackSize)
	for i := range trk0 {
		trk0[i] = byte((i * 3) & 0xff)
	}
	trk1 := bytes.Repeat([]byte{'Z'}, trackSize)
	// SIMPLE RLE for 11264 'Z's: 0x90 0xFF 'Z' hi(11264) lo(11264)
	trk1Comp := []byte{0x90, 0xff, 'Z', byte(trackSize >> 8), byte(trackSize & 0xff)}

	sum16 := func(b []byte) uint16 {
		var s uint16
		for _, v := range b {
			s += uint16(v)
		}
		return s
	}

	var head [56]byte
	copy(head[0:4], "DMS!")
	binary.BigEndian.PutUint16(head[10:12], 0)    // info (not encrypted, DD)
	binary.BigEndian.PutUint16(head[16:18], 0)    // lowtrack
	binary.BigEndian.PutUint16(head[18:20], 1)    // hightrack
	binary.BigEndian.PutUint16(head[50:52], 1)    // compression mode <= 6
	binary.BigEndian.PutUint16(head[54:56], crc16.ChecksumARC(head[4:54]))

	writeTrack := func(buf *bytes.Buffer, trkNo uint16, mode byte, packed, raw []byte) {
		var th [20]byte
		th[0], th[1] = 'T', 'R'
		binary.BigEndian.PutUint16(th[2:4], trkNo)
		binary.BigEndian.PutUint16(th[6:8], uint16(len(packed)))
		binary.BigEndian.PutUint16(th[8:10], uint16(len(raw)))
		binary.BigEndian.PutUint16(th[10:12], uint16(len(raw)))
		th[12] = 0
		th[13] = mode
		binary.BigEndian.PutUint16(th[14:16], sum16(raw))
		binary.BigEndian.PutUint16(th[16:18], crc16.ChecksumARC(packed))
		binary.BigEndian.PutUint16(th[18:20], crc16.ChecksumARC(th[0:18]))
		buf.Write(th[:])
		buf.Write(packed)
	}

	var buf bytes.Buffer
	buf.Write(head[:])
	writeTrack(&buf, 0, 0, trk0, trk0)
	writeTrack(&buf, 1, 1, trk1Comp, trk1)

	want := make([]byte, 80*trackSize)
	copy(want[0:trackSize], trk0)
	copy(want[trackSize:2*trackSize], trk1)
	return buf.Bytes(), want
}

func TestDMSProbeListExtract(t *testing.T) {
	data, want := buildTestDMS()
	f := New()
	r := bytes.NewReader(data)
	sz := int64(len(data))

	pr := f.Probe(r, sz)
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want ConfidenceExact", pr)
	}
	opts := format.ExtractOptions{OriginalName: "demo.dms"}
	entries, err := f.List(r, sz, opts)
	if err != nil || len(entries) != 1 || entries[0].Name != "demo.adf" || entries[0].Size != int64(len(want)) {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, opts); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["demo.adf"], want) {
		t.Fatalf("extracted demo.adf mismatch")
	}

	// Corrupted header CRC rejected by Probe.
	bad := append([]byte(nil), data...)
	bad[55] ^= 0xff
	if p := f.Probe(bytes.NewReader(bad), int64(len(bad))); p.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone on bad DMS header CRC, got %+v", p)
	}
}
