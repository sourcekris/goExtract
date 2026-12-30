package fiz

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildNewFIZStore(name string, payload []byte) []byte {
	var b bytes.Buffer
	b.WriteString("FIZ\x1a")
	b.WriteByte(0) // Store
	b.WriteByte(byte(len(name)))
	_ = binary.Write(&b, binary.LittleEndian, crc16.ChecksumARC(payload))
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(payload)))
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(payload)))
	_ = binary.Write(&b, binary.LittleEndian, uint16(0x4000))
	_ = binary.Write(&b, binary.LittleEndian, uint16(0x1821))
	b.WriteString(name)
	b.Write(payload)
	return b.Bytes()
}

func buildOldACOPYStore(name string, payload []byte) []byte {
	var hdr [128]byte
	copy(hdr[0:10], "ACOPY011a\x1a")
	binary.LittleEndian.PutUint16(hdr[10:12], 1)

	var rec [83]byte
	rec[0] = '\r'
	rec[1] = '\n'
	rec[2] = 0x01 // Store
	copy(rec[3:68], name)
	rec[68] = 0x20
	binary.LittleEndian.PutUint16(rec[69:71], 0x4000)
	binary.LittleEndian.PutUint16(rec[71:73], 0x1821)
	binary.LittleEndian.PutUint32(rec[73:77], uint32(len(payload)))
	binary.LittleEndian.PutUint32(rec[77:81], uint32(len(payload)))
	binary.LittleEndian.PutUint16(rec[81:83], crc16.ChecksumARC(payload))

	var out bytes.Buffer
	out.Write(hdr[:])
	out.Write(rec[:])
	out.Write(payload)
	return out.Bytes()
}

func TestFIZNewAndOldRoundTrip(t *testing.T) {
	f := New()

	// New FIZ variant
	newArc := buildNewFIZStore("MAX.CTL", []byte("Maximus FIZ v2"))
	if pr := f.Probe(bytes.NewReader(newArc), int64(len(newArc))); pr.Confidence != format.ConfidenceExact || pr.Variant != "FIZ" {
		t.Fatalf("Probe(FIZ) = %+v, want Exact FIZ", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(newArc), int64(len(newArc)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(FIZ) failed: %v", err)
	}
	if string(sink.Files["MAX.CTL"]) != "Maximus FIZ v2" {
		t.Fatalf("MAX.CTL = %q", sink.Files["MAX.CTL"])
	}

	// Old ACOPY variant
	oldArc := buildOldACOPYStore("RENUM.DOC", []byte("Maximus ACOPY v1"))
	if pr := f.Probe(bytes.NewReader(oldArc), int64(len(oldArc))); pr.Confidence != format.ConfidenceExact || pr.Variant != "ACOPY" {
		t.Fatalf("Probe(ACOPY) = %+v, want Exact ACOPY", pr)
	}
	sink2 := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(oldArc), int64(len(oldArc)), sink2, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(ACOPY) failed: %v", err)
	}
	if string(sink2.Files["RENUM.DOC"]) != "Maximus ACOPY v1" {
		t.Fatalf("RENUM.DOC = %q", sink2.Files["RENUM.DOC"])
	}

	// Bad CRC detected on extract.
	badCRC := append([]byte(nil), newArc...)
	badCRC[len(badCRC)-1] ^= 1
	if err := f.Extract(bytes.NewReader(badCRC), int64(len(badCRC)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatal("expected CRC error")
	}
}
