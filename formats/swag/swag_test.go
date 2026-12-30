package swag

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildSWAGEntry(name string, payload []byte) []byte {
	var hdr bytes.Buffer
	hdr.WriteString("-sw0-")
	var u32 [4]byte
	binary.LittleEndian.PutUint32(u32[:], uint32(len(payload)))
	hdr.Write(u32[:]) // cmprLen
	hdr.Write(u32[:]) // origLen
	hdr.Write([]byte{0x00, 0x60, 0x21, 0x1a}) // dosTime, dosDate
	hdr.Write([]byte{0x20, 0x00})             // attr
	hdr.Write(make([]byte, swagMetaLen))      // 165B SWAG metadata
	hdr.WriteByte(byte(len(name)))
	hdr.WriteString(name)
	var u16 [2]byte
	binary.LittleEndian.PutUint16(u16[:], crc16.ChecksumARC(payload))
	hdr.Write(u16[:])

	hb := hdr.Bytes()
	var sum byte
	for _, b := range hb {
		sum += b
	}
	var out bytes.Buffer
	out.WriteByte(byte(len(hb)))
	out.WriteByte(sum)
	out.Write(hb)
	out.Write(payload)
	return out.Bytes()
}

func TestSWAGProbeListExtract(t *testing.T) {
	f := New()
	p1 := []byte("program Hello; begin WriteLn('SWAG'); end.\r\n")
	p2 := []byte("unit Foo; end.\r\n")

	var arc bytes.Buffer
	arc.Write(buildSWAGEntry("0001.PAS", p1))
	arc.Write(buildSWAGEntry("0002.PAS", p2))
	arc.WriteByte(0) // LHA EOF

	r := bytes.NewReader(arc.Bytes())
	sz := int64(arc.Len())
	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	ents, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil || len(ents) != 2 {
		t.Fatalf("List = (%+v, %v)", ents, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["0001.PAS"], p1) || !bytes.Equal(sink.Files["0002.PAS"], p2) {
		t.Fatalf("payload mismatch: %+v", sink.Files)
	}
}
