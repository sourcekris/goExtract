package pcshrink

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

var dclSample = []byte{0x00, 0x04, 0x82, 0x24, 0x25, 0x8f, 0x80, 0x7f}
var dclWant = []byte("AIAIAIAIAIAIA")

func buildV2() []byte {
	var hdr [58]byte
	binary.LittleEndian.PutUint16(hdr[14:16], 0x74)
	binary.LittleEndian.PutUint16(hdr[16:18], 1) // 1 member
	binary.LittleEndian.PutUint16(hdr[18:20], 0x74)

	var mhdr [168]byte
	copy(mhdr[0:128], `SUBDIR\DEMO.TXT`)
	binary.LittleEndian.PutUint32(mhdr[136:140], uint32(len(dclSample)))
	binary.LittleEndian.PutUint16(mhdr[140:142], 0x2821)
	binary.LittleEndian.PutUint16(mhdr[144:146], 0x6000)

	var buf bytes.Buffer
	buf.Write(hdr[:])
	buf.Write(mhdr[:])
	buf.Write(dclSample)
	return buf.Bytes()
}

func buildV1() []byte {
	var hdr [56]byte
	hdr[13] = 0x74
	binary.LittleEndian.PutUint16(hdr[14:16], 1)
	hdr[16] = 0x74

	var mhdr [48]byte
	copy(mhdr[0:14], "OLD.TXT")
	binary.LittleEndian.PutUint32(mhdr[20:24], uint32(len(dclSample)))
	binary.LittleEndian.PutUint16(mhdr[24:26], 0x2821)
	binary.LittleEndian.PutUint16(mhdr[26:28], 0x6000)

	var buf bytes.Buffer
	buf.Write(hdr[:])
	buf.Write(mhdr[:])
	buf.Write(dclSample)
	return buf.Bytes()
}

func TestPCShrinkV1AndV2(t *testing.T) {
	f := New()

	v2 := buildV2()
	r2 := bytes.NewReader(v2)
	if res := f.Probe(r2, int64(len(v2))); res.Confidence < format.ConfidenceExact || res.Variant != "v2" {
		t.Fatalf("v2 Probe failed: %+v", res)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r2, int64(len(v2)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("v2 Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["SUBDIR/DEMO.TXT"], dclWant) {
		t.Fatalf("v2 mismatch: got %q", sink.Files["SUBDIR/DEMO.TXT"])
	}

	v1 := buildV1()
	r1 := bytes.NewReader(v1)
	if res := f.Probe(r1, int64(len(v1))); res.Confidence < format.ConfidenceHeuristic || res.Variant != "v1" {
		t.Fatalf("v1 Probe failed: %+v", res)
	}
	sink1 := testutil.NewMemorySink()
	if err := f.Extract(r1, int64(len(v1)), sink1, format.ExtractOptions{}); err != nil {
		t.Fatalf("v1 Extract failed: %v", err)
	}
	if !bytes.Equal(sink1.Files["OLD.TXT"], dclWant) {
		t.Fatalf("v1 mismatch: got %q", sink1.Files["OLD.TXT"])
	}
}
