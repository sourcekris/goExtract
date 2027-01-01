package stx_test

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/formats/stx"
	"github.com/sourcekris/goExtract/pkg/format"
)

type memSink struct {
	files map[string][]byte
}

func (m *memSink) WriteEntry(e format.Entry, r io.Reader) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if m.files == nil {
		m.files = make(map[string][]byte)
	}
	m.files[e.Name] = data
	return nil
}

func buildSyntheticSTX() []byte {
	var buf bytes.Buffer
	var fhdr [16]byte
	copy(fhdr[0:4], "RSY\x00")
	binary.LittleEndian.PutUint16(fhdr[4:6], 3) // version 3
	fhdr[10] = 1                                // 1 track
	fhdr[11] = 2                                // revision 2
	buf.Write(fhdr[:])

	var boot [512]byte
	binary.LittleEndian.PutUint16(boot[11:13], 512)
	binary.LittleEndian.PutUint16(boot[24:26], 9)
	binary.LittleEndian.PutUint16(boot[26:28], 1)
	copy(boot[30:], "ATARI ST PASTI TEST")

	var thdr [16]byte
	binary.LittleEndian.PutUint32(thdr[0:4], uint32(16+16+512))
	binary.LittleEndian.PutUint16(thdr[8:10], 1)  // 1 sector
	binary.LittleEndian.PutUint16(thdr[10:12], 1) // TRK_SECT
	thdr[14] = 0                                  // track 0, side 0
	buf.Write(thdr[:])

	var sdesc [16]byte
	binary.LittleEndian.PutUint32(sdesc[0:4], 0) // dataOffset=0
	sdesc[10] = 1                                // sector 1
	sdesc[11] = 2                                // sizeCode 2 -> 512 bytes
	buf.Write(sdesc[:])
	buf.Write(boot[:])
	return buf.Bytes()
}

func TestSyntheticSTX(t *testing.T) {
	raw := buildSyntheticSTX()
	f := stx.New()
	if res := f.Probe(bytes.NewReader(raw), int64(len(raw))); res.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %v, want exact", res.Confidence)
	}
	var sink memSink
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), &sink, format.ExtractOptions{OriginalName: "demo.stx"}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	got, ok := sink.files["demo.st"]
	if !ok || len(got) != 512 {
		t.Fatalf("unexpected output: %d files", len(sink.files))
	}
	if !bytes.Contains(got, []byte("ATARI ST PASTI TEST")) {
		t.Fatalf("missing boot sector payload")
	}
}

func TestSembianceSTX(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "stx")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("corpus not present: %v", err)
	}
	f := stx.New()
	ok := 0
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, de.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", de.Name(), err)
		}
		r := bytes.NewReader(data)
		if res := f.Probe(r, int64(len(data))); res.Confidence == format.ConfidenceNone {
			t.Errorf("%s: Probe=none", de.Name())
			continue
		}
		var sink memSink
		if err := f.Extract(r, int64(len(data)), &sink, format.ExtractOptions{OriginalName: de.Name()}); err != nil {
			t.Errorf("%s: Extract: %v", de.Name(), err)
			continue
		}
		if len(sink.files) != 1 {
			t.Errorf("%s: unexpected extracted image count %d", de.Name(), len(sink.files))
			continue
		}
		ok++
	}
	t.Logf("extracted %d/%d stx samples", ok, len(entries))
}
