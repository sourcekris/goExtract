package blorb

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestBlorb() ([]byte, []byte, []byte, []byte) {
	story := []byte("Glul\x00\x03\x01\x02STORY")
	aiffBody := []byte("AIFFCOMM\x00\x00\x00\x00")
	xmlMeta := []byte("<ifindex/>")

	// Layout:
	// 0..12:   FORM <len> IFRS
	// 12..48:  RIdx (8 hdr + 4 count + 2*12 entries = 36 bytes)
	// 48..:    GLUL chunk (8 + 13 + 1 pad = 22 bytes -> ends at 70)
	// 70..:    FORM chunk (8 + 12 = 20 bytes -> ends at 90)
	// 90..:    IFmd chunk (8 + 10 = 18 bytes -> ends at 108)
	var body bytes.Buffer
	body.WriteString("IFRS")

	// RIdx chunk at file offset 12
	body.WriteString("RIdx")
	_ = binary.Write(&body, binary.BigEndian, uint32(28))
	_ = binary.Write(&body, binary.BigEndian, uint32(2))
	body.WriteString("Exec")
	_ = binary.Write(&body, binary.BigEndian, uint32(0))
	_ = binary.Write(&body, binary.BigEndian, uint32(48))
	body.WriteString("Snd ")
	_ = binary.Write(&body, binary.BigEndian, uint32(3))
	_ = binary.Write(&body, binary.BigEndian, uint32(70))

	// GLUL at offset 48 (odd length 13 -> padded to 14)
	body.WriteString("GLUL")
	_ = binary.Write(&body, binary.BigEndian, uint32(len(story)))
	body.Write(story)
	body.WriteByte(0)

	// Embedded FORM AIFF at offset 70
	body.WriteString("FORM")
	_ = binary.Write(&body, binary.BigEndian, uint32(len(aiffBody)))
	body.Write(aiffBody)

	// IFmd metadata at offset 90
	body.WriteString("IFmd")
	_ = binary.Write(&body, binary.BigEndian, uint32(len(xmlMeta)))
	body.Write(xmlMeta)

	var out bytes.Buffer
	out.WriteString("FORM")
	_ = binary.Write(&out, binary.BigEndian, uint32(body.Len()))
	out.Write(body.Bytes())

	var fullAIFF bytes.Buffer
	fullAIFF.WriteString("FORM")
	_ = binary.Write(&fullAIFF, binary.BigEndian, uint32(len(aiffBody)))
	fullAIFF.Write(aiffBody)

	return out.Bytes(), story, fullAIFF.Bytes(), xmlMeta
}

func TestBlorbProbeListExtract(t *testing.T) {
	data, wantStory, wantAIFF, wantXML := buildTestBlorb()
	f := New()
	r := bytes.NewReader(data)
	sz := int64(len(data))

	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want ConfidenceExact", pr)
	}
	entries, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil || len(entries) != 3 {
		t.Fatalf("List = (%+v, %v), want 3 entries", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["exec_0.ulx"], wantStory) {
		t.Fatalf("exec_0.ulx mismatch: %q", sink.Files["exec_0.ulx"])
	}
	if !bytes.Equal(sink.Files["snd_3.aiff"], wantAIFF) {
		t.Fatalf("snd_3.aiff mismatch: %q", sink.Files["snd_3.aiff"])
	}
	if !bytes.Equal(sink.Files["ifiction.xml"], wantXML) {
		t.Fatalf("ifiction.xml mismatch: %q", sink.Files["ifiction.xml"])
	}

	// Reject non-IFRS FORM container.
	bad := append([]byte(nil), data...)
	copy(bad[8:12], "ILBM")
	if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone on non-IFRS IFF, got %+v", pr)
	}
}
