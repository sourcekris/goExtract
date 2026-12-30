package packdir

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestPackDir() []byte {
	var b bytes.Buffer
	b.WriteString("PACK\x00")
	_ = binary.Write(&b, binary.LittleEndian, uint32(1)) // maxBits = 13

	// Root dir: "ADFS::Disc.$.!App" with 1 child subdir
	b.WriteString("ADFS::Disc.$.!App\x00")
	_ = binary.Write(&b, binary.LittleEndian, uint32(0xfff00043)) // loadAddr
	_ = binary.Write(&b, binary.LittleEndian, uint32(0x80000000)) // execAddr
	_ = binary.Write(&b, binary.LittleEndian, uint32(1))          // 1 child
	_ = binary.Write(&b, binary.LittleEndian, uint32(0))          // attribs

	// Subdir "docs" with 1 uncompressed file
	b.WriteString("docs\x00")
	_ = binary.Write(&b, binary.LittleEndian, uint32(0xfff00043))
	_ = binary.Write(&b, binary.LittleEndian, uint32(0x80000000))
	_ = binary.Write(&b, binary.LittleEndian, uint32(1)) // 1 child
	_ = binary.Write(&b, binary.LittleEndian, uint32(0))
	_ = binary.Write(&b, binary.LittleEndian, uint32(1)) // objType=1 (dir)

	// Regular file "readme/txt" (RISC OS '/' -> '.')
	payload := []byte("Acorn RISC OS PackDir")
	b.WriteString("readme/txt\x00")
	_ = binary.Write(&b, binary.LittleEndian, uint32(0xfff00043))
	_ = binary.Write(&b, binary.LittleEndian, uint32(0x80000000))
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(payload)))
	_ = binary.Write(&b, binary.LittleEndian, uint32(3))
	_ = binary.Write(&b, binary.LittleEndian, uint32(0))          // objType=0 (file)
	_ = binary.Write(&b, binary.LittleEndian, uint32(0xffffffff)) // uncompressed
	b.Write(payload)
	return b.Bytes()
}

func TestPackDirRoundTrip(t *testing.T) {
	data := buildTestPackDir()
	f := New()
	r := bytes.NewReader(data)
	size := int64(len(data))

	pr := f.Probe(r, size)
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "LZW-13" {
		t.Fatalf("Probe = %+v, want Exact LZW-13", pr)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["!App/docs/readme.txt"]) != "Acorn RISC OS PackDir" {
		t.Fatalf("extracted files = %+v", sink.Files)
	}
}

func TestPackDirRejectsGitPack(t *testing.T) {
	f := New()
	// Git packfile v2: "PACK" + BE32(2) + BE32(10)
	gitPack := make([]byte, 64)
	copy(gitPack[0:4], "PACK")
	binary.BigEndian.PutUint32(gitPack[4:8], 2)
	binary.BigEndian.PutUint32(gitPack[8:12], 10)
	if pr := f.Probe(bytes.NewReader(gitPack), int64(len(gitPack))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("Probe(gitPack) = %+v, want None", pr)
	}
}
