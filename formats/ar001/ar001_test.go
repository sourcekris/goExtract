package ar001_test

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"

	"github.com/sourcekris/goExtract/formats/ar001"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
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

func buildSyntheticAR001(name string, payload []byte) []byte {
	var body bytes.Buffer
	binary.Write(&body, binary.LittleEndian, uint16(0)) // method 0 (Store)
	body.WriteByte(0)                                   // file type 0 (binary)
	body.Write(make([]byte, 5))                         // 5B timestamp
	binary.Write(&body, binary.LittleEndian, uint32(len(payload)))
	binary.Write(&body, binary.LittleEndian, uint32(len(payload)))
	binary.Write(&body, binary.LittleEndian, crc16.ChecksumX25(payload))
	body.WriteString(name)

	var out bytes.Buffer
	binary.Write(&out, binary.LittleEndian, uint16(body.Len()))
	out.Write(body.Bytes())
	binary.Write(&out, binary.LittleEndian, crc16.ChecksumX25(body.Bytes()))
	binary.Write(&out, binary.LittleEndian, uint16(0)) // first_ext_hdr_size = 0
	out.Write(payload)
	binary.Write(&out, binary.LittleEndian, uint16(0)) // end-of-archive marker
	return out.Bytes()
}

func TestSyntheticAR001(t *testing.T) {
	if got := crc16.ChecksumX25([]byte("123456789")); got != 0x906E {
		t.Fatalf("ChecksumX25 check = 0x%04x, want 0x906e", got)
	}
	want := []byte("Okumura ar001 synthetic round-trip test!")
	raw := buildSyntheticAR001("hello.txt", want)
	f := ar001.New()
	if res := f.Probe(bytes.NewReader(raw), int64(len(raw))); res.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %v, want exact", res.Confidence)
	}
	var sink memSink
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), &sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if got, ok := sink.files["hello.txt"]; !ok || !bytes.Equal(got, want) {
		t.Fatalf("unexpected output: %v", sink.files)
	}
}
