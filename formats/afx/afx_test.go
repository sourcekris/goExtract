package afx

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestAFX(name string, payload, comp []byte, crcVal uint16) []byte {
	var hdr bytes.Buffer
	hdr.WriteString("-afx-")
	_ = binary.Write(&hdr, binary.LittleEndian, uint32(len(comp)))
	_ = binary.Write(&hdr, binary.LittleEndian, uint32(len(payload)))
	_ = binary.Write(&hdr, binary.LittleEndian, uint32(0)) // DOS time/date
	hdr.WriteByte(0x20)                                    // attr
	hdr.WriteByte(0x00)                                    // level 0
	hdr.WriteByte(byte(len(name)))
	hdr.WriteString(name)
	_ = binary.Write(&hdr, binary.LittleEndian, crcVal)
	hdr.Write([]byte{'A', 0x00, 0x00})

	hb := hdr.Bytes()
	var sum byte
	for _, b := range hb {
		sum += b
	}
	out := make([]byte, 0, 2+len(hb)+len(comp))
	out = append(out, byte(len(hb)), sum)
	out = append(out, hb...)
	out = append(out, comp...)
	return out
}

func TestAFXRoundTripAndAtariDriveStrip(t *testing.T) {
	// 4 literals ('A','B','C','D') followed by 4-byte match at ringpos 4078 (0xFEE):
	// flags = 0b00001111 = 0x0F (bits 0..3 lit, bit 4 match); lo=0xEE, hi=0xF1 (len=1+3=4)
	comp := []byte{0x0f, 'A', 'B', 'C', 'D', 0xee, 0xf1}
	want := []byte("ABCDABCD")
	data := buildTestAFX(`C:\SUB\HELLO.TXT`, want, comp, crc16.ChecksumARC(want))

	f := New()
	r := bytes.NewReader(data)
	size := int64(len(data))

	if pr := f.Probe(r, size); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	entries, err := f.List(r, size, format.ExtractOptions{})
	if err != nil || len(entries) != 1 || entries[0].Name != "SUB/HELLO.TXT" {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["SUB/HELLO.TXT"], want) {
		t.Fatalf("got %q, want %q", sink.Files["SUB/HELLO.TXT"], want)
	}

	// Atari AFX files sometimes carry a wrong header CRC on valid streams.
	badCRC := buildTestAFX("TEST.BIN", want, comp, 0xdead)
	sink2 := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(badCRC), int64(len(badCRC)), sink2, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(wrong header CRC) should tolerate Atari AFX quirk, got: %v", err)
	}
	if !bytes.Equal(sink2.Files["TEST.BIN"], want) {
		t.Fatalf("got %q, want %q", sink2.Files["TEST.BIN"], want)
	}

	// Corrupted stream with many unconsumed trailing bytes must fail.
	corruptComp := append(append([]byte{}, comp...), make([]byte, 32)...)
	corrupt := buildTestAFX("BAD.BIN", want, corruptComp, 0)
	if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatal("expected error on corrupt AFX stream with trailing unconsumed bytes")
	}

	// Negative probe on non-AFX LHA method.
	if pr := f.Probe(bytes.NewReader([]byte("\x19\x00-lh5-notafx00000000000000")), 26); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("Probe(non-AFX) = %+v, want None", pr)
	}
}
