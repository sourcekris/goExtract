package binary2

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildMember(name string, fileType byte, payload []byte, follow byte, phantom byte) []byte {
	var hdr [headerSize]byte
	hdr[0] = 0x0A
	hdr[1] = 0x47
	hdr[2] = 0x4C
	hdr[3] = 0xC3 // access
	hdr[4] = fileType
	// ProDOS date: 1989-07-04 => ((89)<<9) | (7<<5) | 4
	binary.LittleEndian.PutUint16(hdr[10:12], (89<<9)|(7<<5)|4)
	// ProDOS time: 14:30 => (14<<8) | 30
	binary.LittleEndian.PutUint16(hdr[12:14], (14<<8)|30)
	hdr[18] = 0x02
	hdr[19] = 0x00
	eof := uint32(len(payload))
	hdr[20] = byte(eof)
	hdr[21] = byte(eof >> 8)
	hdr[22] = byte(eof >> 16)
	hdr[23] = byte(len(name))
	copy(hdr[24:], name)
	hdr[116] = byte(eof >> 24)
	hdr[124] = phantom
	hdr[126] = 1 // Binary II v1
	hdr[127] = follow

	var out bytes.Buffer
	out.Write(hdr[:])
	if fileType != fileTypeDir && len(payload) > 0 {
		out.Write(payload)
		if rem := len(payload) % 128; rem != 0 {
			out.Write(make([]byte, 128-rem))
		}
	}
	return out.Bytes()
}

func TestBinaryIIChainedAndPhantom(t *testing.T) {
	file1 := []byte("Apple II ProDOS Binary II file #1!")
	file2 := bytes.Repeat([]byte("Second chained file in .BNY archive.\n"), 5) // > 128 bytes
	phantomData := []byte{0x00, 0x00, 'n', 'o', 't', 'e', 0x00}

	var arc bytes.Buffer
	arc.Write(buildMember("DOCS", fileTypeDir, nil, 3, 0))
	arc.Write(buildMember("PHANTOM", 0x04, phantomData, 2, 1))
	arc.Write(buildMember("DOCS/READ.ME", 0x04, file1, 1, 0))
	arc.Write(buildMember("DOCS/DATA.TXT", 0x04, file2, 0, 0))
	raw := arc.Bytes()

	f := &Format{}
	pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}

	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List error: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("len(entries) = %d, want 3 (1 dir + 2 real files; phantom skipped)", len(entries))
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if !bytes.Equal(sink.Files["DOCS/READ.ME"], file1) {
		t.Fatalf("DOCS/READ.ME mismatch")
	}
	if !bytes.Equal(sink.Files["DOCS/DATA.TXT"], file2) {
		t.Fatalf("DOCS/DATA.TXT mismatch")
	}

	// Verify invalid magic fails Probe.
	bad := append([]byte(nil), raw...)
	bad[18] = 0x99
	if pr2 := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr2.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone for bad magic, got %v", pr2.Confidence)
	}
}

func TestBinaryIISpacePaddedName(t *testing.T) {
	payload := []byte("ProDOS space-padded header test")
	raw := buildMember("BIMAGE", 0x06, payload, 0, 0)
	// Simulate Apple II shrinkers that space-pad bytes 24+nameLen..87 with 0x20.
	for i := 24 + len("BIMAGE"); i < 88; i++ {
		raw[i] = ' '
	}

	f := &Format{}
	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 1 || entries[0].Name != "BIMAGE" {
		t.Fatalf("entries = %+v, want single entry named BIMAGE", entries)
	}
}
