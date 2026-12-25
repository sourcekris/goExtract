package egg

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"hash/crc32"
	"strings"
	"testing"

	"github.com/ulikunitz/xz/lzma"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func appendLE32(buf *bytes.Buffer, v uint32) {
	_ = binary.Write(buf, binary.LittleEndian, v)
}

func appendLE16(buf *bytes.Buffer, v uint16) {
	_ = binary.Write(buf, binary.LittleEndian, v)
}

func appendLE64(buf *bytes.Buffer, v uint64) {
	_ = binary.Write(buf, binary.LittleEndian, v)
}

func appendFilenameExtra(buf *bytes.Buffer, name string) {
	appendLE32(buf, magicFilename)
	buf.WriteByte(0x00) // UTF-8, relative, 16-bit size
	appendLE16(buf, uint16(len(name)))
	buf.WriteString(name)
}

func appendBlock(buf *bytes.Buffer, method uint8, rawData []byte, compData []byte) {
	appendLE32(buf, magicBlock)
	buf.WriteByte(method)
	buf.WriteByte(0)
	appendLE32(buf, uint32(len(rawData)))
	appendLE32(buf, uint32(len(compData)))
	appendLE32(buf, crc32.ChecksumIEEE(rawData))
	appendLE32(buf, magicEnd) // end of block extras
	buf.Write(compData)
}

func compressDeflate(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func compressEGGLZMA(t *testing.T, raw []byte) []byte {
	t.Helper()
	var alone bytes.Buffer
	w, err := lzma.NewWriter(&alone)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// Standard LZMA-Alone is [5 bytes props][8 bytes LE size][stream].
	// EGG LZMA block payload is [4 prefix bytes][5 bytes props][stream].
	b := alone.Bytes()
	if len(b) < 13 {
		t.Fatalf("short LZMA output")
	}
	out := make([]byte, 0, 4+5+len(b)-13)
	out = append(out, 0x09, 0x04, 0x05, 0x00) // 4-byte EGG LZMA version/props header
	out = append(out, b[:5]...)               // 5-byte LZMA props
	out = append(out, b[13:]...)              // raw LZMA stream
	return out
}

func TestEGGStoreDeflateLZMAAndDir(t *testing.T) {
	var arc bytes.Buffer
	// Global header
	appendLE32(&arc, magicEGG)
	appendLE16(&arc, 0x0100)
	appendLE32(&arc, 0x12345678)
	appendLE32(&arc, 0)
	appendLE32(&arc, magicEnd) // global extras end

	// File 0: Stored
	raw0 := []byte("stored egg payload")
	appendLE32(&arc, magicFile)
	appendLE32(&arc, 0)
	appendLE64(&arc, uint64(len(raw0)))
	appendFilenameExtra(&arc, "store.txt")
	appendLE32(&arc, magicEnd)
	appendBlock(&arc, methodStore, raw0, raw0)

	// File 1: Deflate
	raw1 := []byte(strings.Repeat("deflated egg content! ", 20))
	appendLE32(&arc, magicFile)
	appendLE32(&arc, 1)
	appendLE64(&arc, uint64(len(raw1)))
	appendFilenameExtra(&arc, "sub/deflate.txt")
	appendLE32(&arc, magicEnd)
	appendBlock(&arc, methodDeflate, raw1, compressDeflate(t, raw1))

	// File 2: LZMA
	raw2 := []byte(strings.Repeat("lzma compressed egg data 1234567890 ", 25))
	appendLE32(&arc, magicFile)
	appendLE32(&arc, 2)
	appendLE64(&arc, uint64(len(raw2)))
	appendFilenameExtra(&arc, "lzma.bin")
	appendLE32(&arc, magicEnd)
	appendBlock(&arc, methodLZMA, raw2, compressEGGLZMA(t, raw2))

	// Archive footer END
	appendLE32(&arc, magicEnd)

	data := arc.Bytes()
	f := &Format{}
	r := bytes.NewReader(data)

	pr := f.Probe(r, int64(len(data)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["store.txt"]) != string(raw0) {
		t.Errorf("store.txt mismatch")
	}
	if string(sink.Files["sub/deflate.txt"]) != string(raw1) {
		t.Errorf("sub/deflate.txt mismatch")
	}
	if string(sink.Files["lzma.bin"]) != string(raw2) {
		t.Errorf("lzma.bin mismatch")
	}
}

func TestEGGSolidArchive(t *testing.T) {
	var arc bytes.Buffer
	appendLE32(&arc, magicEGG)
	appendLE16(&arc, 0x0100)
	appendLE32(&arc, 0x99887766)
	appendLE32(&arc, 0)
	// Solid header extra field
	appendLE32(&arc, magicSolid)
	arc.WriteByte(0)
	appendLE16(&arc, 0)
	appendLE32(&arc, magicEnd)

	rawA := []byte("first solid file ")
	rawB := []byte("second solid file!")

	// File headers first
	appendLE32(&arc, magicFile)
	appendLE32(&arc, 0)
	appendLE64(&arc, uint64(len(rawA)))
	appendFilenameExtra(&arc, "a.txt")
	appendLE32(&arc, magicEnd)

	appendLE32(&arc, magicFile)
	appendLE32(&arc, 1)
	appendLE64(&arc, uint64(len(rawB)))
	appendFilenameExtra(&arc, "b.txt")
	appendLE32(&arc, magicEnd)

	// Shared solid block
	combined := append(append([]byte{}, rawA...), rawB...)
	appendBlock(&arc, methodDeflate, combined, compressDeflate(t, combined))
	appendLE32(&arc, magicEnd)

	data := arc.Bytes()
	f := &Format{}
	r := bytes.NewReader(data)
	pr := f.Probe(r, int64(len(data)))
	if pr.Confidence != format.ConfidenceExact || !strings.Contains(pr.Variant, "solid") {
		t.Fatalf("Probe = %+v, want Exact solid", pr)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract solid failed: %v", err)
	}
	if string(sink.Files["a.txt"]) != string(rawA) || string(sink.Files["b.txt"]) != string(rawB) {
		t.Fatalf("solid files mismatch: %+v", sink.Files)
	}
}
