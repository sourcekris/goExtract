package wad

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func TestWADExtractAndDedup(t *testing.T) {
	l1 := []byte("PLAYPAL-DATA")
	l2 := []byte("MAP01-THINGS")
	l3 := []byte("MAP02-THINGS")

	var out bytes.Buffer
	out.WriteString("PWAD")
	_ = binary.Write(&out, binary.LittleEndian, uint32(3))
	dirOff := uint32(12 + len(l1) + len(l2) + len(l3))
	_ = binary.Write(&out, binary.LittleEndian, dirOff)
	out.Write(l1)
	out.Write(l2)
	out.Write(l3)

	writeDir := func(off, sz uint32, name string) {
		_ = binary.Write(&out, binary.LittleEndian, off)
		_ = binary.Write(&out, binary.LittleEndian, sz)
		var nb [8]byte
		copy(nb[:], name)
		out.Write(nb[:])
	}
	writeDir(12, uint32(len(l1)), "PLAYPAL")
	writeDir(12+uint32(len(l1)), uint32(len(l2)), "THINGS")
	writeDir(12+uint32(len(l1)+len(l2)), uint32(len(l3)), "THINGS")

	raw := out.Bytes()
	f := &Format{}
	if pr := f.Probe(bytes.NewReader(raw), int64(len(raw))); pr.Confidence != format.ConfidenceExact || pr.Variant != "PWAD" {
		t.Fatalf("Probe = %+v", pr)
	}
	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil || len(entries) != 3 {
		t.Fatalf("List = (%d, %v)", len(entries), err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if !bytes.Equal(sink.Files["PLAYPAL"], l1) || !bytes.Equal(sink.Files["THINGS"], l2) || !bytes.Equal(sink.Files["THINGS_2"], l3) {
		t.Fatalf("extracted lumps mismatch: %+v", sink.Files)
	}
}

func TestWAD3Extract(t *testing.T) {
	l1 := []byte("GOLDSRC-TEX-DATA")
	var out bytes.Buffer
	out.WriteString("WAD3")
	_ = binary.Write(&out, binary.LittleEndian, uint32(1))
	_ = binary.Write(&out, binary.LittleEndian, uint32(12+len(l1)))
	out.Write(l1)

	// 32-byte WAD3 directory record
	_ = binary.Write(&out, binary.LittleEndian, uint32(12))
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(l1)))
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(l1)))
	out.Write([]byte{0x43, 0x00, 0x00, 0x00}) // type=0x43, comp=0
	var name [16]byte
	copy(name[:], "+0pcv_unit")
	out.Write(name[:])

	raw := out.Bytes()
	f := &Format{}
	if pr := f.Probe(bytes.NewReader(raw), int64(len(raw))); pr.Confidence != format.ConfidenceExact || pr.Variant != "WAD3" {
		t.Fatalf("Probe(WAD3) = %+v", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(WAD3) error: %v", err)
	}
	if !bytes.Equal(sink.Files["+0pcv_unit"], l1) {
		t.Fatalf("WAD3 lump mismatch: %+v", sink.Files)
	}
}
