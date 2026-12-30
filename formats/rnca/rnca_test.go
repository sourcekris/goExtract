package rnca

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestRNCA() []byte {
	// Two blocks: RNC0 store ("ALPHA") and RNC2 compressed ("RNC2C2").
	blk0 := append([]byte{'R', 'N', 'C', 0, 0, 0, 0, 5}, []byte("ALPHA")...)

	want1 := []byte("RNC2C2")
	packed1 := []byte{0x03, 'R', 'N', 'C', '2', 0x78, 0x01, 0x00}
	blk1 := make([]byte, 18+len(packed1))
	copy(blk1[0:4], "RNC\x02")
	binary.BigEndian.PutUint32(blk1[4:8], uint32(len(want1)))
	binary.BigEndian.PutUint32(blk1[8:12], uint32(len(packed1)))
	binary.BigEndian.PutUint16(blk1[12:14], crc16.ChecksumARC(want1))
	binary.BigEndian.PutUint16(blk1[14:16], crc16.ChecksumARC(packed1))
	blk1[17] = 1
	copy(blk1[18:], packed1)

	// Section 1: dir "SUB", file "A.TXT"
	// Section 2: dir "..\\DIR" (traversal prefix safely stripped -> "DIR"), file "B.TXT"
	sec1Len := 2 + len("SUB") + 1 + len("A.TXT") + 1 + 4 + 1
	sec2Len := 2 + len(`..\DIR`) + 1 + len("B.TXT") + 1 + 4 + 1
	dirEnd := 8 + sec1Len + sec2Len
	off0 := uint32(dirEnd)
	off1 := uint32(dirEnd + len(blk0))

	var b bytes.Buffer
	b.WriteString("RNCA")
	_ = binary.Write(&b, binary.BigEndian, uint16(dirEnd))
	_ = binary.Write(&b, binary.BigEndian, uint16(0))

	_ = binary.Write(&b, binary.BigEndian, uint16(8+sec1Len))
	b.WriteString("SUB\x00")
	b.WriteString("A.TXT\x00")
	_ = binary.Write(&b, binary.BigEndian, off0)
	b.WriteByte(0)

	_ = binary.Write(&b, binary.BigEndian, uint16(dirEnd))
	b.WriteString("..\\DIR\x00")
	b.WriteString("B.TXT\x00")
	_ = binary.Write(&b, binary.BigEndian, off1)
	b.WriteByte(0)

	b.Write(blk0)
	b.Write(blk1)
	return b.Bytes()
}

func TestRNCARoundTrip(t *testing.T) {
	f := New()
	data := buildTestRNCA()
	r := bytes.NewReader(data)
	size := int64(len(data))

	if pr := f.Probe(r, size); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	entries, err := f.List(r, size, format.ExtractOptions{})
	if err != nil || len(entries) != 2 {
		t.Fatalf("List = (%+v, %v), want 2 entries", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["SUB/A.TXT"]) != "ALPHA" {
		t.Fatalf("SUB/A.TXT = %q, want ALPHA", sink.Files["SUB/A.TXT"])
	}
	if string(sink.Files["DIR/B.TXT"]) != "RNC2C2" {
		t.Fatalf("DIR/B.TXT = %q, want RNC2C2", sink.Files["DIR/B.TXT"])
	}

	if pr := f.Probe(bytes.NewReader([]byte("RNCA\x00\x04\x00\x0012345678")), 16); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("Probe(bad) = %+v, want None", pr)
	}
}
