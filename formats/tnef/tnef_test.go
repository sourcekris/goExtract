package tnef

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func writeTNEFAttr(buf *bytes.Buffer, level byte, id uint32, val []byte) {
	buf.WriteByte(level)
	var u32 [4]byte
	binary.LittleEndian.PutUint32(u32[:], id)
	buf.Write(u32[:])
	binary.LittleEndian.PutUint32(u32[:], uint32(len(val)))
	buf.Write(u32[:])
	buf.Write(val)
	var u16 [2]byte
	binary.LittleEndian.PutUint16(u16[:], tnefChecksum(val))
	buf.Write(u16[:])
}

func TestTNEFProbeListExtract(t *testing.T) {
	f := New()
	want := []byte("Attachment payload inside winmail.dat")

	var buf bytes.Buffer
	var u32 [4]byte
	binary.LittleEndian.PutUint32(u32[:], tnefSignature)
	buf.Write(u32[:])
	buf.Write([]byte{0x01, 0x00}) // legacy key

	// Start attachment, title, modify date, data
	writeTNEFAttr(&buf, lvlAttachment, attAttachRenddata, make([]byte, 14))
	writeTNEFAttr(&buf, lvlAttachment, attAttachTitle, append([]byte("REPORT.TXT"), 0))
	var dt [12]byte
	binary.LittleEndian.PutUint16(dt[0:2], 2001)
	binary.LittleEndian.PutUint16(dt[2:4], 6)
	binary.LittleEndian.PutUint16(dt[4:6], 15)
	writeTNEFAttr(&buf, lvlAttachment, attAttachModifyDate, dt[:])
	writeTNEFAttr(&buf, lvlAttachment, attAttachData, want)

	r := bytes.NewReader(buf.Bytes())
	sz := int64(buf.Len())
	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	ents, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil || len(ents) != 1 || ents[0].Name != "REPORT.TXT" {
		t.Fatalf("List = (%+v, %v)", ents, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["REPORT.TXT"], want) {
		t.Fatalf("got %q want %q", sink.Files["REPORT.TXT"], want)
	}
}
