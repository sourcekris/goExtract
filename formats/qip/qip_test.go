package qip

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

// Classic PKWARE DCL vector that decompresses to "AIAIAIAIAIAIA" (13 bytes).
var dclSample = []byte{0x00, 0x04, 0x82, 0x24, 0x25, 0x8f, 0x80, 0x7f}
var dclWant = []byte("AIAIAIAIAIAIA")

func buildQIPv2() []byte {
	// 16-byte file header + 16-byte index entry (member at offset 32)
	var buf bytes.Buffer
	buf.WriteString("QP")
	var u16 [2]byte
	var u32 [4]byte
	binary.LittleEndian.PutUint16(u16[:], 1) // numMembers
	buf.Write(u16[:])
	binary.LittleEndian.PutUint32(u32[:], 16) // indexLen
	buf.Write(u32[:])
	buf.WriteByte(0x02) // ver marker at offset 8
	buf.Write(make([]byte, 7))

	// Index record (16 bytes): member offset = 32
	binary.LittleEndian.PutUint32(u32[:], 32)
	buf.Write(u32[:])
	buf.Write(make([]byte, 12))

	// Member header (36 bytes) at offset 32
	buf.WriteString("QD")
	buf.Write([]byte{0, 0})
	binary.LittleEndian.PutUint32(u32[:], uint32(len(dclSample)))
	buf.Write(u32[:])
	binary.LittleEndian.PutUint16(u16[:], 1) // index
	buf.Write(u16[:])
	binary.LittleEndian.PutUint32(u32[:], crc32.ChecksumIEEE(dclWant))
	buf.Write(u32[:])
	buf.WriteByte(0x20) // DOS attr
	buf.Write([]byte{0x00, 0x60, 0x21, 0x28}) // DOS time + date
	binary.LittleEndian.PutUint32(u32[:], uint32(len(dclWant)))
	buf.Write(u32[:])
	var name [13]byte
	copy(name[:], "HELLO.TXT")
	buf.Write(name[:])
	buf.Write(dclSample)
	return buf.Bytes()
}

func buildQIPv1() []byte {
	var buf bytes.Buffer
	var u16 [2]byte
	var u32 [4]byte
	buf.WriteString("QD")
	buf.Write([]byte{0, 0})
	binary.LittleEndian.PutUint32(u32[:], uint32(len(dclSample)))
	buf.Write(u32[:])
	binary.LittleEndian.PutUint16(u16[:], 1)
	buf.Write(u16[:])
	buf.WriteByte(0x20)
	buf.Write([]byte{0x00, 0x60, 0x21, 0x28})
	binary.LittleEndian.PutUint32(u32[:], uint32(len(dclWant)))
	buf.Write(u32[:])
	var name [13]byte
	copy(name[:], "V1FILE.TXT")
	buf.Write(name[:])
	buf.Write(dclSample)
	return buf.Bytes()
}

func TestQIPv1Andv2(t *testing.T) {
	f := New()

	v2 := buildQIPv2()
	r2 := bytes.NewReader(v2)
	if res := f.Probe(r2, int64(len(v2))); res.Confidence < format.ConfidenceExact || res.Variant != "v2" {
		t.Fatalf("v2 Probe failed: %+v", res)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r2, int64(len(v2)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("v2 Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["HELLO.TXT"], dclWant) {
		t.Fatalf("v2 payload mismatch: got %q want %q", sink.Files["HELLO.TXT"], dclWant)
	}

	v1 := buildQIPv1()
	r1 := bytes.NewReader(v1)
	if res := f.Probe(r1, int64(len(v1))); res.Confidence < format.ConfidenceHeuristic || res.Variant != "v1" {
		t.Fatalf("v1 Probe failed: %+v", res)
	}
	sink1 := testutil.NewMemorySink()
	if err := f.Extract(r1, int64(len(v1)), sink1, format.ExtractOptions{}); err != nil {
		t.Fatalf("v1 Extract failed: %v", err)
	}
	if !bytes.Equal(sink1.Files["V1FILE.TXT"], dclWant) {
		t.Fatalf("v1 payload mismatch: got %q want %q", sink1.Files["V1FILE.TXT"], dclWant)
	}
}
