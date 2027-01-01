package artipack_test

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/formats/artipack"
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

func buildSyntheticArtipack(name string, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteString("ARTIPACK")
	binary.Write(&buf, binary.LittleEndian, uint16(0x0100))
	binary.Write(&buf, binary.LittleEndian, uint16(1))
	dataPos := uint32(16)
	cmprLen := uint32(4 + len(payload))
	dirPos := dataPos + cmprLen
	binary.Write(&buf, binary.LittleEndian, dirPos)

	binary.Write(&buf, binary.LittleEndian, uint32(0))
	buf.Write(payload)

	var rec [34]byte
	copy(rec[0:13], name)
	binary.LittleEndian.PutUint32(rec[14:18], dataPos)
	binary.LittleEndian.PutUint32(rec[18:22], 0)
	binary.LittleEndian.PutUint32(rec[22:26], cmprLen)
	buf.Write(rec[:])
	return buf.Bytes()
}

func TestSyntheticArtipack(t *testing.T) {
	raw := buildSyntheticArtipack("EMPTY.TXT", nil)
	f := artipack.New()
	if res := f.Probe(bytes.NewReader(raw), int64(len(raw))); res.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %v, want exact", res.Confidence)
	}
	var sink memSink
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), &sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if _, ok := sink.files["EMPTY.TXT"]; !ok || len(sink.files) != 1 {
		t.Fatalf("unexpected output: %v", sink.files)
	}
}

func TestSembianceArtipack(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "artisoftInstallationPackage")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("corpus not present: %v", err)
	}
	f := artipack.New()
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
		if err := f.Extract(r, int64(len(data)), &sink, format.ExtractOptions{}); err != nil {
			t.Errorf("%s: Extract: %v", de.Name(), err)
			continue
		}
		if len(sink.files) == 0 {
			t.Errorf("%s: 0 files extracted", de.Name())
			continue
		}
		ok++
	}
	t.Logf("extracted %d/%d artisoftInstallationPackage samples", ok, len(entries))
}
