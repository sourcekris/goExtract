package pmc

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

func TestSembiancePMC(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "powerPlayerMusicCruncher")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("sembiance powerPlayerMusicCruncher corpus not present: %v", err)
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
		t.Fatal("no powerPlayerMusicCruncher samples tested")
	}
	t.Logf("extracted %d/%d powerPlayerMusicCruncher samples", tested, len(entries))
}
