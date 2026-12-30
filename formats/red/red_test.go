package red

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildREDMember(name string, payload []byte, segNum, isLast uint16) []byte {
	var hdr [41]byte
	hdr[0] = 'R'
	hdr[1] = 'R'
	hdr[2] = 0x01
	hdr[3] = 41
	binary.LittleEndian.PutUint16(hdr[4:6], 0x4000) // DOS time
	binary.LittleEndian.PutUint16(hdr[6:8], 0x1a21) // DOS date
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(payload)))
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(payload)))
	crc := crc16.ChecksumIBM3740(payload)
	binary.LittleEndian.PutUint16(hdr[16:18], crc)
	binary.LittleEndian.PutUint16(hdr[18:20], crc)
	binary.LittleEndian.PutUint16(hdr[20:22], segNum)
	binary.LittleEndian.PutUint16(hdr[22:24], isLast)
	binary.LittleEndian.PutUint16(hdr[24:26], 1) // Store
	copy(hdr[26:39], name)
	hdrCRC := crc16.ChecksumIBM3740(hdr[2:39])
	binary.BigEndian.PutUint16(hdr[39:41], hdrCRC)
	return append(hdr[:], payload...)
}

func TestREDRoundTripAndSplitRejection(t *testing.T) {
	var arc bytes.Buffer
	arc.Write(buildREDMember("HELLO.TXT", []byte("Knowledge Dynamics RED"), 0, 1))
	arc.Write(buildREDMember("TWO.BIN", []byte{1, 2, 3, 4}, 0, 1))

	f := New()
	r := bytes.NewReader(arc.Bytes())
	size := int64(arc.Len())

	if pr := f.Probe(r, size); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	entries, err := f.List(r, size, format.ExtractOptions{})
	if err != nil || len(entries) != 2 {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["HELLO.TXT"]) != "Knowledge Dynamics RED" {
		t.Fatalf("HELLO.TXT = %q", sink.Files["HELLO.TXT"])
	}
	if !bytes.Equal(sink.Files["TWO.BIN"], []byte{1, 2, 3, 4}) {
		t.Fatalf("TWO.BIN = %x", sink.Files["TWO.BIN"])
	}

	// Split volume fragment: Probe accepts (valid header CRC), Extract rejects cleanly.
	split := buildREDMember("PART.DAT", []byte("fragment"), 2, 1)
	if pr := f.Probe(bytes.NewReader(split), int64(len(split))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(split) = %+v, want Exact", pr)
	}
	if err := f.Extract(bytes.NewReader(split), int64(len(split)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatal("expected error extracting split RED fragment")
	}

	// Corrupted header CRC rejected by Probe.
	bad := append([]byte(nil), split...)
	bad[40] ^= 0xff
	if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("Probe(bad CRC) = %+v, want None", pr)
	}
}

func TestDesegmentLH5(t *testing.T) {
	chunk := []byte("segmented payload bytes")
	var seg bytes.Buffer
	seg.Write(chunk)
	_ = binary.Write(&seg, binary.BigEndian, crc16.ChecksumIBM3740(chunk))

	got, err := desegmentLH5(seg.Bytes())
	if err != nil || !bytes.Equal(got, chunk) {
		t.Fatalf("desegmentLH5 = (%q, %v), want %q", got, err, chunk)
	}
	bad := append([]byte(nil), seg.Bytes()...)
	bad[len(bad)-1] ^= 1
	if _, err := desegmentLH5(bad); err == nil {
		t.Fatal("expected CRC error on corrupted segment")
	}
}
