package jampacker

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"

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

func buildSyntheticJAMLZW(payload []byte) []byte {
	// LZW! writes backward: readBit=1 followed by literal byte.
	// For 4 bytes "JAM!", read backward so last byte in stream is flag byte 0xFF,
	// preceded by payload bytes in forward order (since BackwardInput reads from end!).
	// Wait: BackwardInput reads:
	//   readBit() pulls flag byte from end -> 0xFF (8 LSB 1-bits)
	//   then 4 calls to readByte() pull payload[3], payload[2], payload[1], payload[0] into BackwardOutput (from end to 0)!
	//   Wait: BackwardOutput writes index 3, 2, 1, 0, so payload[3] goes to out[3], payload[2] to out[2], etc.
	//   Thus stream[12:] = payload[0], payload[1], payload[2], payload[3], 0xFF!
	var out bytes.Buffer
	out.WriteString("LZW!")
	_ = binary.Write(&out, binary.BigEndian, uint32(len(payload)))
	_ = binary.Write(&out, binary.BigEndian, uint32(12+len(payload)+1))
	out.Write(payload)
	out.WriteByte(0xFF)
	return out.Bytes()
}

func TestSyntheticJAMPacker(t *testing.T) {
	want := []byte("JAM!")
	arch := buildSyntheticJAMLZW(want)
	f := New()
	pr := f.Probe(bytes.NewReader(arch), int64(len(arch)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe confidence = %v", pr.Confidence)
	}
	sink := &memSink{}
	if err := f.Extract(bytes.NewReader(arch), int64(len(arch)), sink, format.ExtractOptions{OriginalName: "test.jam"}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.files["test"], want) {
		t.Fatalf("mismatch: got %q, want %q", sink.files["test"], want)
	}
}

func TestSembianceJAMPacker(t *testing.T) {
	fp := filepath.Join("..", "..", "corpus", "sembiance", "files", "jamPacker", "4")
	data, err := os.ReadFile(fp)
	if err != nil {
		t.Skipf("sembiance jamPacker/4 not present: %v", err)
	}
	f := New()
	pr := f.Probe(bytes.NewReader(data), int64(len(data)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe confidence = %v", pr.Confidence)
	}
	sink := &memSink{}
	if err := f.Extract(bytes.NewReader(data), int64(len(data)), sink, format.ExtractOptions{OriginalName: "4"}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if len(sink.files["4.out"]) != 0x170FC {
		t.Fatalf("got %d bytes, want %d", len(sink.files["4.out"]), 0x170FC)
	}
	t.Logf("extracted jamPacker/4 -> %d bytes", len(sink.files["4.out"]))
}
