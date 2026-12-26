package big

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func TestBIGExtract(t *testing.T) {
	d1 := []byte("INI-CONFIG-DATA")
	d2 := []byte("TEXTURE-BYTES")
	n1 := `Data\INI\GameData.ini`
	n2 := `Art\Textures\tank.dds`

	indexSize := (8 + len(n1) + 1) + (8 + len(n2) + 1)
	dataStart := uint32(16 + indexSize)
	totalSize := dataStart + uint32(len(d1)+len(d2))

	var out bytes.Buffer
	out.WriteString("BIGF")
	_ = binary.Write(&out, binary.LittleEndian, totalSize)
	_ = binary.Write(&out, binary.BigEndian, uint32(2))
	_ = binary.Write(&out, binary.BigEndian, dataStart)
	_ = binary.Write(&out, binary.BigEndian, dataStart)
	_ = binary.Write(&out, binary.BigEndian, uint32(len(d1)))
	out.WriteString(n1)
	out.WriteByte(0)
	_ = binary.Write(&out, binary.BigEndian, dataStart+uint32(len(d1)))
	_ = binary.Write(&out, binary.BigEndian, uint32(len(d2)))
	out.WriteString(n2)
	out.WriteByte(0)
	out.Write(d1)
	out.Write(d2)

	raw := out.Bytes()
	f := &Format{}
	if pr := f.Probe(bytes.NewReader(raw), int64(len(raw))); pr.Confidence != format.ConfidenceExact || pr.Variant != "BIGF" {
		t.Fatalf("Probe = %+v", pr)
	}
	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil || len(entries) != 2 {
		t.Fatalf("List = (%d, %v)", len(entries), err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if !bytes.Equal(sink.Files["Data/INI/GameData.ini"], d1) || !bytes.Equal(sink.Files["Art/Textures/tank.dds"], d2) {
		t.Fatalf("extracted BIG files mismatch: %+v", sink.Files)
	}
}
