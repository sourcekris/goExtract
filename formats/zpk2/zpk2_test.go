package zpk2

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

var dclSample = []byte{0x00, 0x04, 0x82, 0x24, 0x25, 0x8f, 0x80, 0x7f}
var dclWant = []byte("AIAIAIAIAIAIA")

func buildZPK2() []byte {
	var buf bytes.Buffer
	buf.WriteString("zpk2")
	var u16 [2]byte
	binary.LittleEndian.PutUint16(u16[:], 1)
	buf.Write(u16[:])

	var rec [recSize]byte
	copy(rec[0:13], "IMAGE.DAT")
	binary.LittleEndian.PutUint32(rec[13:17], uint32(hdrSize+recSize))
	binary.LittleEndian.PutUint32(rec[17:21], uint32(len(dclSample)))
	binary.LittleEndian.PutUint16(rec[21:23], 0x2821)
	binary.LittleEndian.PutUint16(rec[23:25], 0x6000)
	binary.LittleEndian.PutUint32(rec[29:33], uint32(len(dclWant)))
	buf.Write(rec[:])
	buf.Write(dclSample)
	return buf.Bytes()
}

func TestZPK2RoundTrip(t *testing.T) {
	arc := buildZPK2()
	f := New()
	r := bytes.NewReader(arc)
	if res := f.Probe(r, int64(len(arc))); res.Confidence < format.ConfidenceExact {
		t.Fatalf("Probe failed: %+v", res)
	}
	entries, err := f.List(r, int64(len(arc)), format.ExtractOptions{})
	if err != nil || len(entries) != 1 || entries[0].Name != "IMAGE.DAT" {
		t.Fatalf("List unexpected: %+v %v", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["IMAGE.DAT"], dclWant) {
		t.Fatalf("payload mismatch: got %q want %q", sink.Files["IMAGE.DAT"], dclWant)
	}
}
