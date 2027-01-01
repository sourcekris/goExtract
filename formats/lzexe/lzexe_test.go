package lzexe

import (
	"bytes"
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

func TestDecompressLZEXESynthetic(t *testing.T) {
	// 4 literals ("LZEX") followed by EOF (bits 0, 1, lb=0, hb=0, xb=0):
	// First 16-bit flag word: bits 0..3 = 1,1,1,1 (4 literals), bit 4 = 0, bit 5 = 1 => 0b0000_0000_0010_1111 = 0x002F
	// Stream: [0x2F, 0x00], 'L', 'Z', 'E', 'X', 0x00, 0x00, 0x00
	stream := []byte{0x2F, 0x00, 'L', 'Z', 'E', 'X', 0x00, 0x00, 0x00}
	got, err := decompressLZEXE(stream)
	if err != nil {
		t.Fatalf("decompressLZEXE failed: %v", err)
	}
	if string(got) != "LZEX" {
		t.Fatalf("got %q, want %q", got, "LZEX")
	}
}

func TestSembianceLZEXE(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "lzexePacked")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("sembiance lzexePacked corpus not present: %v", err)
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
		for _, out := range sink.files {
			if len(out) < 28 || string(out[:2]) != "MZ" {
				t.Errorf("%s: unpacked output is not valid MZ EXE", de.Name())
			}
		}
		tested++
	}
	if tested == 0 {
		t.Fatal("no lzexePacked samples tested")
	}
	t.Logf("unpacked %d/%d lzexePacked samples", tested, len(entries))
}
