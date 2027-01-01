package mmcmp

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

func buildSyntheticMMCMP(payload []byte) []byte {
	var csum uint32
	for _, b := range payload {
		csum ^= uint32(b)
		csum = (csum << 1) | (csum >> 31)
	}
	var out bytes.Buffer
	out.WriteString("ziRCONia")
	_ = binary.Write(&out, binary.LittleEndian, uint16(14))      // hdr size
	_ = binary.Write(&out, binary.LittleEndian, uint16(0x1310))  // version
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))       // numBlocks
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(payload)))
	_ = binary.Write(&out, binary.LittleEndian, uint32(24)) // blocksOffset
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))  // pad to 24

	// Block table at 24: single block at 28
	_ = binary.Write(&out, binary.LittleEndian, uint32(28))

	// Block header at 28 (20 bytes)
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(payload))) // unpacked
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(payload))) // packed
	_ = binary.Write(&out, binary.LittleEndian, csum)                 // checksum
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))            // subBlocks
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))            // flags (store)
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))            // packTableSize
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))            // bitCount-1

	// Sub-block 0 (8 bytes): offset=0, size=len(payload)
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(payload)))
	out.Write(payload)
	return out.Bytes()
}

func TestSyntheticMMCMP(t *testing.T) {
	want := []byte("Hello MMCMP Music Module!")
	arch := buildSyntheticMMCMP(want)
	f := New()
	pr := f.Probe(bytes.NewReader(arch), int64(len(arch)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe confidence = %v", pr.Confidence)
	}
	sink := &memSink{}
	if err := f.Extract(bytes.NewReader(arch), int64(len(arch)), sink, format.ExtractOptions{OriginalName: "song.mmcmp"}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.files["song"], want) {
		t.Fatalf("mismatch: got %q, want %q", sink.files["song"], want)
	}
}

func TestSembianceMMCMP(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "musicModuleCompressed")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("sembiance musicModuleCompressed corpus not present: %v", err)
	}
	f := New()
	tested := 0
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, de.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", de.Name(), err)
		}
		pr := f.Probe(bytes.NewReader(data), int64(len(data)))
		if pr.Confidence != format.ConfidenceExact {
			t.Errorf("%s: Probe confidence = %v", de.Name(), pr.Confidence)
			continue
		}
		sink := &memSink{}
		if err := f.Extract(bytes.NewReader(data), int64(len(data)), sink, format.ExtractOptions{OriginalName: de.Name()}); err != nil {
			t.Errorf("%s: Extract failed: %v", de.Name(), err)
			continue
		}
		tested++
	}
	if tested == 0 {
		t.Fatal("no musicModuleCompressed samples tested")
	}
	t.Logf("extracted %d/%d musicModuleCompressed samples", tested, len(entries))
}
