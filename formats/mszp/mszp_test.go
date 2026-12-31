package mszp

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestMSZP(chunks [][]byte) []byte {
	var totalRaw uint32
	for _, c := range chunks {
		totalRaw += uint32(len(c))
	}
	var out bytes.Buffer
	out.WriteString("mszp")
	_ = binary.Write(&out, binary.LittleEndian, totalRaw)
	_ = binary.Write(&out, binary.LittleEndian, uint32(32768))
	for _, c := range chunks {
		var fb bytes.Buffer
		fw, _ := flate.NewWriter(&fb, flate.DefaultCompression)
		_, _ = fw.Write(c)
		_ = fw.Close()
		_ = binary.Write(&out, binary.LittleEndian, uint16(len(c)))
		_ = binary.Write(&out, binary.LittleEndian, uint16(fb.Len()+2))
		out.WriteString("CK")
		out.Write(fb.Bytes())
	}
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	return out.Bytes()
}

func TestMSZPProbeListExtract(t *testing.T) {
	p1 := bytes.Repeat([]byte("HELLO MSZP CHUNK 1! "), 40)
	p2 := []byte("CHUNK 2 TRAILER.")
	data := buildTestMSZP([][]byte{p1, p2})
	want := append(append([]byte(nil), p1...), p2...)

	f := New()
	r := bytes.NewReader(data)
	sz := int64(len(data))

	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want ConfidenceExact", pr)
	}
	opts := format.ExtractOptions{OriginalName: "doc.htm.mszp"}
	entries, err := f.List(r, sz, opts)
	if err != nil || len(entries) != 1 || entries[0].Name != "doc.htm" || entries[0].Size != int64(len(want)) {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, opts); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["doc.htm"], want) {
		t.Fatalf("extracted payload mismatch")
	}

	// Reject corrupted CK signature.
	bad := append([]byte(nil), data...)
	bad[16] = 'X'
	if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone on bad CK marker, got %+v", pr)
	}
}
