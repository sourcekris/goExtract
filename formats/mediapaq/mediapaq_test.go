package mediapaq

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestMediaPaq() ([]byte, []byte, []byte) {
	gifPayload := []byte("GIF89a\x01\x00\x01\x00\x00\x00\x00;")
	wmfPayload := append(append([]byte(nil), wmfPlaceable...), []byte("WMFBODY")...)

	var rec bytes.Buffer
	_ = binary.Write(&rec, binary.LittleEndian, uint16(recordSig))
	_ = binary.Write(&rec, binary.LittleEndian, uint32(0x23))
	_ = binary.Write(&rec, binary.LittleEndian, uint16(recordAppID))
	rec.WriteString("CLIP01.WMF\x00")
	// Preview GIF with 4-byte length prefix
	_ = binary.Write(&rec, binary.LittleEndian, uint32(len(gifPayload)))
	rec.Write(gifPayload)
	// 6-byte native bridge (LE32 len + LE16 marker=1) + WMF
	_ = binary.Write(&rec, binary.LittleEndian, uint32(len(wmfPayload)))
	_ = binary.Write(&rec, binary.LittleEndian, uint16(1))
	rec.Write(wmfPayload)

	recBytes := rec.Bytes()
	tocOff := uint32(12 + len(recBytes))

	var out bytes.Buffer
	out.WriteString(magic)
	_ = binary.Write(&out, binary.LittleEndian, uint32(12))
	_ = binary.Write(&out, binary.LittleEndian, tocOff)
	out.Write(recBytes)

	// TOC
	tocName := "CLIP01.WMF"
	_ = binary.Write(&out, binary.LittleEndian, uint16(1)) // entryCount
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(tocMarker))
	_ = binary.Write(&out, binary.LittleEndian, uint32(12))
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(recBytes)))
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(tocName)))
	out.WriteString(tocName)
	out.WriteByte(0) // TOC terminator

	return out.Bytes(), gifPayload, wmfPayload
}

func TestMediaPaqProbeListExtract(t *testing.T) {
	data, wantGIF, wantWMF := buildTestMediaPaq()
	f := New()
	r := bytes.NewReader(data)
	sz := int64(len(data))

	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want ConfidenceExact", pr)
	}
	entries, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil || len(entries) != 2 {
		t.Fatalf("List = (%+v, %v), want 2 entries", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["0000_CLIP01_preview.gif"], wantGIF) {
		t.Fatalf("preview gif mismatch")
	}
	if !bytes.Equal(sink.Files["0000_CLIP01_native.wmf"], wantWMF) {
		t.Fatalf("native wmf mismatch")
	}

	// Reject missing trailing NUL terminator.
	bad := append([]byte(nil), data...)
	bad[len(bad)-1] = 1
	if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone on bad terminator, got %+v", pr)
	}
}
