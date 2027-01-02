package qfc

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildClassicQFC() []byte {
	var b bytes.Buffer
	b.WriteString(magicClassic)
	files := []struct {
		name string
		data []byte
	}{
		{`hello.txt`, []byte("Hello QFC v2!\n")},
		{`sub\deep.txt`, []byte("Nested QFC v2 file.\n")},
	}
	for _, f := range files {
		b.WriteByte(entryID)
		sz := uint32(len(f.data))
		b.WriteByte(byte(sz))
		b.WriteByte(byte(sz >> 8))
		b.WriteByte(byte(sz >> 16))
		_ = binary.Write(&b, binary.LittleEndian, uint32(0x58210000))
		b.WriteByte(0x20)
		b.WriteByte(byte(len(f.name)))
		b.WriteString(f.name)
		b.Write(f.data)
	}
	return b.Bytes()
}

func buildExtendedQFC() []byte {
	var b bytes.Buffer
	b.WriteString(magicExtended)
	files := []struct {
		name string
		data []byte
	}{
		{`small.txt`, []byte("Small QFC v3!")},
		{`sub\medium.bin`, bytes.Repeat([]byte("QFC3"), 100)}, // 400 bytes -> 2-byte size
	}
	for _, f := range files {
		b.WriteByte(entryID)
		_ = binary.Write(&b, binary.LittleEndian, crc32.ChecksumIEEE(f.data))
		_ = binary.Write(&b, binary.LittleEndian, uint32(0x58210000))
		sz := uint32(len(f.data))
		sizeBytes := 1
		if sz >= 0x100 {
			sizeBytes = 2
		}
		attr := byte(0x20) | byte((sizeBytes-1)<<6)
		b.WriteByte(attr)
		for i := 0; i < sizeBytes; i++ {
			b.WriteByte(byte(sz >> uint(8*i)))
		}
		b.WriteByte(byte(len(f.name)))
		b.WriteString(f.name)
		b.Write(f.data)
	}
	return b.Bytes()
}

func TestQFCClassicAndExtended(t *testing.T) {
	f := &Format{}

	rawV2 := buildClassicQFC()
	if pr := f.Probe(bytes.NewReader(rawV2), int64(len(rawV2))); pr.Confidence != format.ConfidenceExact || pr.Variant != "QFC v2" {
		t.Fatalf("v2 Probe = %+v", pr)
	}
	sinkV2 := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(rawV2), int64(len(rawV2)), sinkV2, format.ExtractOptions{}); err != nil {
		t.Fatalf("v2 Extract: %v", err)
	}
	if string(sinkV2.Files["hello.txt"]) != "Hello QFC v2!\n" || string(sinkV2.Files["sub/deep.txt"]) != "Nested QFC v2 file.\n" {
		t.Fatalf("v2 extracted mismatch: %+v", sinkV2.Files)
	}

	rawV3 := buildExtendedQFC()
	if pr := f.Probe(bytes.NewReader(rawV3), int64(len(rawV3))); pr.Confidence != format.ConfidenceExact || pr.Variant != "QFC v3 (Extended)" {
		t.Fatalf("v3 Probe = %+v", pr)
	}
	sinkV3 := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(rawV3), int64(len(rawV3)), sinkV3, format.ExtractOptions{}); err != nil {
		t.Fatalf("v3 Extract: %v", err)
	}
	if string(sinkV3.Files["small.txt"]) != "Small QFC v3!" || !bytes.Equal(sinkV3.Files["sub/medium.bin"], bytes.Repeat([]byte("QFC3"), 100)) {
		t.Fatalf("v3 extracted mismatch")
	}
}
