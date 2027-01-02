package bzip

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func TestSembianceBZip(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "bzip")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("sembiance bzip corpus not present: %v", err)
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
		sink := testutil.NewMemorySink()
		if err := f.Extract(bytes.NewReader(data), int64(len(data)), sink, format.ExtractOptions{OriginalName: de.Name()}); err != nil {
			t.Errorf("%s: Extract failed: %v", de.Name(), err)
			continue
		}
		for name, out := range sink.Files {
			if len(out) == 0 {
				t.Errorf("%s: extracted empty output %s", de.Name(), name)
			}
			t.Logf("%s -> %s (%d bytes)", de.Name(), name, len(out))
		}
		tested++
	}
	if tested == 0 {
		t.Fatal("no bzip samples tested")
	}
}
