package far

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildFARv3(name string, payload []byte, decompressedSize uint32) []byte {
	var buf bytes.Buffer
	buf.WriteString(magic)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(3)) // version 3
	dataOff := uint32(16)
	manifestOff := dataOff + uint32(len(payload))
	_ = binary.Write(&buf, binary.LittleEndian, manifestOff)
	buf.Write(payload)

	_ = binary.Write(&buf, binary.LittleEndian, uint32(1)) // 1 entry
	_ = binary.Write(&buf, binary.LittleEndian, decompressedSize)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(payload)))
	_ = binary.Write(&buf, binary.LittleEndian, dataOff)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(name)))
	buf.WriteString(name)
	return buf.Bytes()
}

func TestFARStoredAndRefPackDetection(t *testing.T) {
	f := &Format{}

	// 1. Stored FAR v3 entry extracts cleanly.
	storedArc := buildFARv3("hello.txt", []byte("SIMS"), 4)
	pr := f.Probe(bytes.NewReader(storedArc), int64(len(storedArc)))
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "3" {
		t.Fatalf("Probe = %+v, want Exact v3", pr)
	}
	entries, err := f.List(bytes.NewReader(storedArc), int64(len(storedArc)), format.ExtractOptions{})
	if err != nil || len(entries) != 1 || entries[0].Method != "Store" {
		t.Fatalf("List stored = (%+v, %v), want Store", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(storedArc), int64(len(storedArc)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract stored failed: %v", err)
	}
	if string(sink.Files["hello.txt"]) != "SIMS" {
		t.Fatalf("got %q, want SIMS", sink.Files["hello.txt"])
	}

	// 2. Compressed RefPack FAR v3 entry (compressedSize != decompressedSize) must report
	// Method="RefPack" in List() and fail explicitly in Extract() instead of writing corrupt raw bytes.
	refPackArc := buildFARv3("packed.dat", []byte{0x10, 0xFB, 0x00, 0x20}, 32)
	entries, err = f.List(bytes.NewReader(refPackArc), int64(len(refPackArc)), format.ExtractOptions{})
	if err != nil || len(entries) != 1 || entries[0].Method != "RefPack" {
		t.Fatalf("List RefPack = (%+v, %v), want Method=RefPack", entries, err)
	}
	sink2 := testutil.NewMemorySink()
	err = f.Extract(bytes.NewReader(refPackArc), int64(len(refPackArc)), sink2, format.ExtractOptions{})
	if err == nil || !strings.Contains(err.Error(), "RefPack") {
		t.Fatalf("Extract RefPack err = %v, want explicit RefPack unsupported error", err)
	}
	if len(sink2.Files) != 0 {
		t.Fatalf("expected no files written for unsupported RefPack entry, got %v", sink2.Files)
	}
}
