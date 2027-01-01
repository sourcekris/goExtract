package vic2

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

func buildSyntheticVic2() []byte {
	// Root at node 255:
	//   table[255] = 0 -> left=0, right=256
	//   table[0]   = 0x8000 | 0xFF (RLE marker = bit 0)
	//   table[256] = 2 -> left=1, right=257
	//   table[1]   = 0x8000 | 'V' (bits 10)
	//   table[257] = 0x8000 | '2' (bits 11)
	var table [512]uint16
	table[255] = 0
	table[0] = 0x80FF
	table[256] = 2
	table[1] = 0x8000 | 'V'
	table[257] = 0x8000 | '2'

	// Encode: rleMarker (0), 'V' (1,0), '2' (1,1), 'V' (1,0), '2' (1,1) -> "V2V2"
	// LSBBitReader::readBitsBE32 reads bits LSB-first from each BE32 word:
	// bit0=0 (rle), bit1=1,bit2=0 ('V'), bit3=1,bit4=1 ('2'), bit5=1,bit6=0 ('V'), bit7=1,bit8=1 ('2')
	// word = 0b1_1_0_1_1_1_0_1_0 = 0x1BA
	var word uint32 = 0x1BA

	var out bytes.Buffer
	out.WriteString("Vic2")
	_ = binary.Write(&out, binary.BigEndian, uint32(4))    // rawSize = "V2V2"
	_ = binary.Write(&out, binary.BigEndian, uint32(1028)) // 1024 tree + 4 bytes bitstream
	for i := 0; i < 512; i++ {
		_ = binary.Write(&out, binary.BigEndian, table[i])
	}
	_ = binary.Write(&out, binary.BigEndian, word)
	return out.Bytes()
}

func TestSyntheticVic2(t *testing.T) {
	arch := buildSyntheticVic2()
	f := New()
	pr := f.Probe(bytes.NewReader(arch), int64(len(arch)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe confidence = %v", pr.Confidence)
	}
	sink := &memSink{}
	if err := f.Extract(bytes.NewReader(arch), int64(len(arch)), sink, format.ExtractOptions{OriginalName: "test.vic2"}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.files["test"]) != "V2V2" {
		t.Fatalf("got %q, want %q", sink.files["test"], "V2V2")
	}
}

func TestSembianceVic2(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "vic2Huffman")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("sembiance vic2Huffman corpus not present: %v", err)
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
		t.Fatal("no vic2Huffman samples tested")
	}
	t.Logf("extracted %d/%d vic2Huffman samples", tested, len(entries))
}
