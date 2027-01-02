package uue

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const goldenUUEB64 = "H4sIAIpgzGEAA0tKTc/MUzAzMVEw4FI2NTVV5UrgSs1L4QIA/50+/xgAAAA="

func TestUUEProbeListExtract(t *testing.T) {
	f := &Format{}
	if f.ID() != "uue" || f.Headerless() {
		t.Fatalf("unexpected metadata: id=%q headerless=%v", f.ID(), f.Headerless())
	}

	raw := testutil.DecodeGzipBase64(t, goldenUUEB64)
	r := bytes.NewReader(raw)
	sz := int64(len(raw))

	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	entries, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil || len(entries) != 1 || entries[0].Name != "0" {
		t.Fatalf("List = (%+v, %v), want 1 entry '0'", entries, err)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if string(sink.Files["0"]) != "UUE" {
		t.Fatalf("got %q, want %q", string(sink.Files["0"]), "UUE")
	}
}

func TestUUENegativeAndTruncated(t *testing.T) {
	f := &Format{}
	for _, bad := range [][]byte{
		nil,
		{},
		[]byte("plain text without begin header\n"),
		[]byte("begin 644 a.txt\n"), // missing end
		[]byte("begin 644 a.txt\nzzzzzz\nend\n"),
	} {
		if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
			t.Errorf("Probe(%q) = %+v, want None", bad, pr)
		}
	}
}

func TestSembianceUUE(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "uue")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("corpus not present: %v", err)
	}
	f := &Format{}
	knownXXE := map[string]bool{
		"PICTURE.XXE": true,
		"startkt2":    true,
	}
	ok := 0
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, de.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", de.Name(), err)
		}
		r := bytes.NewReader(data)
		pr := f.Probe(r, int64(len(data)))
		if knownXXE[de.Name()] {
			if pr.Confidence != format.ConfidenceNone {
				t.Errorf("%s (XXencode): falsely probed as UUE %+v", de.Name(), pr)
			}
			continue
		}
		if pr.Confidence == format.ConfidenceNone {
			t.Errorf("%s: Probe=none", de.Name())
			continue
		}
		sink := testutil.NewMemorySink()
		if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
			t.Errorf("%s: Extract: %v", de.Name(), err)
			continue
		}
		if len(sink.Files) == 0 {
			t.Errorf("%s: 0 files extracted", de.Name())
			continue
		}
		ok++
	}
	if ok < 14 {
		t.Errorf("extracted only %d uue samples, want at least 14", ok)
	}
	t.Logf("extracted %d/%d uue samples (2 XXencode skipped)", ok, len(entries))
}
