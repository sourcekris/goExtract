package spark

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildSparkMember(method byte, name string, packed, orig []byte, loadAddr, execAddr uint32) []byte {
	var hdr [41]byte
	hdr[0] = 0x1A
	hdr[1] = method
	copy(hdr[2:15], name)
	binary.LittleEndian.PutUint32(hdr[15:19], uint32(len(packed)))
	binary.LittleEndian.PutUint16(hdr[19:21], 0x2154)
	binary.LittleEndian.PutUint16(hdr[21:23], 0x6000)
	binary.LittleEndian.PutUint16(hdr[23:25], crc16.ChecksumARC(orig))
	binary.LittleEndian.PutUint32(hdr[25:29], uint32(len(orig)))
	binary.LittleEndian.PutUint32(hdr[29:33], loadAddr)
	binary.LittleEndian.PutUint32(hdr[33:37], execAddr)
	binary.LittleEndian.PutUint32(hdr[37:41], 0x00000003) // RISC OS read/write attribs
	var out bytes.Buffer
	out.Write(hdr[:])
	out.Write(packed)
	return out.Bytes()
}

func TestSparkStoreRLE90AndNestedSubdir(t *testing.T) {
	// Nested Spark sub-archive representing directory "Docs" (RISC OS filetype 0xDDC).
	rleOrig := []byte("AAAAABBBBB")
	rlePacked := []byte{'A', 0x90, 5, 'B', 0x90, 5}
	var subArc bytes.Buffer
	subArc.Write(buildSparkMember(0x83, "README", rlePacked, rleOrig, 0xFFFFF048, 0x12345678))
	subArc.Write([]byte{0x1A, 0x80})

	rootOrig := []byte("SPARK-ROOT")
	var arc bytes.Buffer
	arc.Write(buildSparkMember(0x82, "HELLO", rootOrig, rootOrig, 0xFFFFF048, 0x12345678))
	// Filetype 0xDDC => loadAddr = 0xFFFDDC48
	arc.Write(buildSparkMember(0x82, "Docs", subArc.Bytes(), subArc.Bytes(), 0xFFFDDC48, 0x12345678))
	arc.Write([]byte{0x1A, 0x80})

	raw := arc.Bytes()
	f := &Format{}
	pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "Spark" {
		t.Fatalf("Probe = %+v, want Exact Spark", pr)
	}

	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil || len(entries) != 3 {
		t.Fatalf("List = (%+v, %v), want 3 entries", entries, err)
	}
	if !entries[1].IsDir || entries[1].Name != "Docs" {
		t.Fatalf("expected Docs directory entry, got %+v", entries[1])
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["HELLO"]) != "SPARK-ROOT" {
		t.Fatalf("HELLO = %q, want SPARK-ROOT", sink.Files["HELLO"])
	}
	if string(sink.Files["Docs/README"]) != "AAAAABBBBB" {
		t.Fatalf("Docs/README = %q, want AAAAABBBBB", sink.Files["Docs/README"])
	}
}

func TestSparkMethodFFCompressedLZW(t *testing.T) {
	// Encode "ABABAB" in 9-bit LSB Unix compress LZW (maxBits=12 prefix byte).
	// Codes: 'A'(65), 'B'(66), 257("AB"), 257("AB") => 4 * 9 bits = 36 bits.
	codes := []uint32{'A', 'B', 257, 257}
	var lzwBuf bytes.Buffer
	lzwBuf.WriteByte(12) // maxBits = 12
	var bitBuf uint64
	nbits := 0
	for _, c := range codes {
		bitBuf |= uint64(c) << uint(nbits)
		nbits += 9
		for nbits >= 8 {
			lzwBuf.WriteByte(byte(bitBuf & 0xFF))
			bitBuf >>= 8
			nbits -= 8
		}
	}
	if nbits > 0 {
		lzwBuf.WriteByte(byte(bitBuf & 0xFF))
	}

	orig := []byte("ABABAB")
	var arc bytes.Buffer
	arc.Write(buildSparkMember(0xFF, "LZW.TXT", lzwBuf.Bytes(), orig, 0xFFFFF048, 0x12345678))
	arc.Write([]byte{0x1A, 0x80})

	raw := arc.Bytes()
	f := &Format{}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract 0xFF error: %v", err)
	}
	if !bytes.Equal(sink.Files["LZW.TXT"], orig) {
		t.Fatalf("LZW.TXT = %q, want %q", sink.Files["LZW.TXT"], orig)
	}
}
