package tpac

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"

	"github.com/sourcekris/goExtract/pkg/format"
)

type memSink struct {
	files map[string][]byte
}

func (m *memSink) WriteEntry(e format.Entry, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.files[e.Name] = b
	return nil
}

func buildTestTPAC() []byte {
	var b bytes.Buffer
	b.Write([]byte{4, 'T', 'P', 'A', 'C', 3, '1', '.', '7'})

	files := []struct {
		name string
		data []byte
	}{
		{"HELLO.TXT", []byte("Hello Tim Gordon TPAC 1.7!\n")},
		{"DATA.BIN", []byte{0, 1, 2, 3, 4, 5, 6, 7}},
	}
	for _, f := range files {
		var nameBuf [12]byte
		copy(nameBuf[:], f.name)
		// Deliberately leave trailing bytes non-zero to verify Pascal length handling.
		for i := len(f.name); i < 12; i++ {
			nameBuf[i] = 'X'
		}
		b.WriteByte(byte(len(f.name)))
		b.Write(nameBuf[:])
		_ = binary.Write(&b, binary.LittleEndian, int32(len(f.data)))
		b.Write(f.data)
	}
	return b.Bytes()
}

func TestTPACRoundTrip(t *testing.T) {
	raw := buildTestTPAC()
	f := &Format{}
	pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "TPAC 1.7" {
		t.Fatalf("Probe = %+v", pr)
	}
	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("List len = %d, want 2", len(entries))
	}
	sink := &memSink{files: map[string][]byte{}}
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if string(sink.files["HELLO.TXT"]) != "Hello Tim Gordon TPAC 1.7!\n" {
		t.Errorf("HELLO.TXT = %q", sink.files["HELLO.TXT"])
	}
	if !bytes.Equal(sink.files["DATA.BIN"], []byte{0, 1, 2, 3, 4, 5, 6, 7}) {
		t.Errorf("DATA.BIN mismatch")
	}
}
