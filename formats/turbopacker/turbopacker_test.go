package turbopacker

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

func buildSyntheticTPWM(payload []byte) []byte {
	var out bytes.Buffer
	out.WriteString("TPWM")
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], uint32(len(payload)))
	out.Write(u32[:])
	// Emit literal groups of 8 (flag byte 0x00 followed by up to 8 literal bytes).
	for i := 0; i < len(payload); i += 8 {
		out.WriteByte(0x00)
		end := i + 8
		if end > len(payload) {
			end = len(payload)
		}
		out.Write(payload[i:end])
	}
	return out.Bytes()
}

func TestSyntheticTPWM(t *testing.T) {
	want := []byte("Hello Amiga Turbo Packer!")
	arch := buildSyntheticTPWM(want)
	f := New()
	pr := f.Probe(bytes.NewReader(arch), int64(len(arch)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe confidence = %v", pr.Confidence)
	}
	sink := &memSink{}
	if err := f.Extract(bytes.NewReader(arch), int64(len(arch)), sink, format.ExtractOptions{OriginalName: "test.tpwm"}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.files["test"], want) {
		t.Fatalf("mismatch: got %q, want %q", sink.files["test"], want)
	}
}

func TestSembianceTurboPacker(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "turboPacker")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("sembiance turboPacker corpus not present: %v", err)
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
		t.Fatal("no turboPacker samples tested")
	}
	t.Logf("extracted %d/%d turboPacker samples", tested, len(entries))
}
