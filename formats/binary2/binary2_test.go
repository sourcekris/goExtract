package binary2

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"

	"github.com/sourcekris/goExtract/pkg/format"
)

type memSink struct {
	files map[string][]byte
	dirs  []string
}

func (m *memSink) WriteEntry(e format.Entry, r io.Reader) error {
	if e.IsDir {
		m.dirs = append(m.dirs, e.Name)
		return nil
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.files[e.Name] = b
	return nil
}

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

	sink := &memSink{files: map[string][]byte{}}
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if !bytes.Equal(sink.files["DOCS/READ.ME"], file1) {
		t.Fatalf("DOCS/READ.ME mismatch")
	}
	if !bytes.Equal(sink.files["DOCS/DATA.TXT"], file2) {
		t.Fatalf("DOCS/DATA.TXT mismatch")
	}
	if len(sink.dirs) != 1 || sink.dirs[0] != "DOCS" {
		t.Fatalf("dirs = %v, want [DOCS]", sink.dirs)
	}

	// Verify invalid magic fails Probe.
	bad := append([]byte(nil), raw...)
	bad[18] = 0x99
	if pr2 := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr2.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone for bad magic, got %v", pr2.Confidence)
	}
}
