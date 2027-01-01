package tpk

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

func buildSyntheticTPK(name, dir string, payload []byte) []byte {
	var body bytes.Buffer
	body.WriteString("-TK0-")
	var u32 [4]byte
	binary.LittleEndian.PutUint32(u32[:], uint32(len(payload)))
	body.Write(u32[:])
	body.Write(u32[:])
	body.Write([]byte{0, 0, 0, 0}) // dos time/date
	body.Write([]byte{0x20, 0x00}) // attribs
	body.WriteString(name)
	body.WriteByte(0)
	if dir != "" {
		body.WriteString(dir)
		body.WriteByte(0)
	}
	b := body.Bytes()
	var sum byte
	for _, x := range b {
		sum += x
	}
	var out bytes.Buffer
	out.WriteByte(byte(len(b) + 2))
	out.WriteByte(sum)
	out.Write(b)
	out.Write(payload)
	out.WriteByte(0)
	return out.Bytes()
}

func TestSyntheticTPK(t *testing.T) {
	want := []byte("Hello TPK world!")
	arch := buildSyntheticTPK("hello.txt", `sub\dir\`, want)
	f := New()

	pr := f.Probe(bytes.NewReader(arch), int64(len(arch)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe confidence = %v", pr.Confidence)
	}
	sink := &memSink{}
	if err := f.Extract(bytes.NewReader(arch), int64(len(arch)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.files["sub/dir/hello.txt"], want) {
		t.Fatalf("mismatch, got %v", sink.files)
	}
}

func TestSembianceTPK(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "tpk")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("sembiance tpk corpus not present: %v", err)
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
		if err := f.Extract(bytes.NewReader(data), int64(len(data)), sink, format.ExtractOptions{}); err != nil {
			t.Errorf("%s: Extract failed: %v", de.Name(), err)
			continue
		}
		if len(sink.files) == 0 {
			t.Errorf("%s: extracted 0 files", de.Name())
		}
		tested++
	}
	if tested == 0 {
		t.Fatal("no tpk samples tested")
	}
	t.Logf("extracted %d/%d tpk samples", tested, len(entries))
}
