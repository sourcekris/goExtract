package appledouble

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/applesd"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildAppleDouble(realName string, rsrc, finderInfo []byte) []byte {
	type desc struct {
		id   uint32
		data []byte
	}
	var items []desc
	if realName != "" {
		items = append(items, desc{id: applesd.EntryRealName, data: []byte(realName)})
	}
	if len(rsrc) > 0 {
		items = append(items, desc{id: applesd.EntryRsrcFork, data: rsrc})
	}
	if len(finderInfo) > 0 {
		items = append(items, desc{id: applesd.EntryFinderInfo, data: finderInfo})
	}

	var out bytes.Buffer
	_ = binary.Write(&out, binary.BigEndian, applesd.MagicDoubleBE)
	_ = binary.Write(&out, binary.BigEndian, uint32(0x00020000)) // v2
	out.Write(make([]byte, 16))
	_ = binary.Write(&out, binary.BigEndian, uint16(len(items)))

	off := uint32(26 + len(items)*12)
	for _, it := range items {
		_ = binary.Write(&out, binary.BigEndian, it.id)
		_ = binary.Write(&out, binary.BigEndian, off)
		_ = binary.Write(&out, binary.BigEndian, uint32(len(it.data)))
		off += uint32(len(it.data))
	}
	for _, it := range items {
		out.Write(it.data)
	}
	return out.Bytes()
}

func TestAppleDoubleRsrcAndFinderInfoFallback(t *testing.T) {
	f := &Format{}

	// 1. Classic AppleDouble with Real Name + Resource Fork.
	rsrc := []byte("MAC-RESOURCE-FORK")
	ad := buildAppleDouble("App.bin", rsrc, make([]byte, 32))
	pr := f.Probe(bytes.NewReader(ad), int64(len(ad)))
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "v2" {
		t.Fatalf("Probe = %+v, want Exact v2", pr)
	}
	entries, err := f.List(bytes.NewReader(ad), int64(len(ad)), format.ExtractOptions{})
	if err != nil || len(entries) != 1 || entries[0].Name != "App.bin.rsrc" {
		t.Fatalf("List = (%+v, %v), want [App.bin.rsrc]", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(ad), int64(len(ad)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["App.bin.rsrc"]) != "MAC-RESOURCE-FORK" {
		t.Fatalf("App.bin.rsrc = %q, want MAC-RESOURCE-FORK", sink.Files["App.bin.rsrc"])
	}

	// 2. macOS ._photo.jpg companion file with FinderInfo only (no Real Name, no rsrc).
	fi := []byte("TEXTttxt" + "0123456789abcdef01234567")
	ad2 := buildAppleDouble("", nil, fi)
	sink2 := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(ad2), int64(len(ad2)), sink2, format.ExtractOptions{OriginalName: "._photo.jpg"}); err != nil {
		t.Fatalf("Extract FinderInfo fallback failed: %v", err)
	}
	if !bytes.Equal(sink2.Files["photo.jpg.finderinfo"], fi) {
		t.Fatalf("photo.jpg.finderinfo mismatch")
	}
}
