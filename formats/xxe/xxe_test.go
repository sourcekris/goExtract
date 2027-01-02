package xxe

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const goldenXXEB64 = "H4sIAHhzzmEAA8tNLUlUKDZVKDEyMDI0NDI2NDQxMDWyUEg2NrcwM7NMMVBIq+BKSk3PzFMwMzFRMOAy9jYOM/aIdNTmSs1L4eICAEHmQxxAAAAA"

func TestXXEProbeListExtract(t *testing.T) {
	f := &Format{}
	if f.ID() != "xxe" || f.Headerless() {
		t.Fatalf("unexpected metadata: id=%q headerless=%v", f.ID(), f.Headerless())
	}

	raw := testutil.DecodeGzipBase64(t, goldenXXEB64)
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
	if string(sink.Files["0"]) != "XXENC" {
		t.Fatalf("got %q, want %q", string(sink.Files["0"]), "XXENC")
	}
}

func TestXXENegativeAndTruncated(t *testing.T) {
	f := &Format{}
	for _, bad := range [][]byte{
		nil,
		{},
		[]byte("plain text without begin header\n"),
		[]byte("begin 644 a.txt\n"),
		[]byte("begin 644 a.txt\n#bad!char@\nend\n"),
	} {
		if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
			t.Errorf("Probe(%q) = %+v, want None", bad, pr)
		}
	}
}

func TestSembianceXXE(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "uue")
	if _, err := os.Stat(dir); err != nil {
		t.Skipf("corpus not present: %v", err)
	}
	f := &Format{}
	samples := []string{"PICTURE.XXE", "startkt2"}
	ok := 0
	for _, name := range samples {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		r := bytes.NewReader(data)
		if pr := f.Probe(r, int64(len(data))); pr.Confidence == format.ConfidenceNone {
			t.Errorf("%s: Probe=none", name)
			continue
		}
		sink := testutil.NewMemorySink()
		if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
			t.Errorf("%s: Extract: %v", name, err)
			continue
		}
		if len(sink.Files) == 0 {
			t.Errorf("%s: 0 files extracted", name)
			continue
		}
		ok++
	}
	t.Logf("extracted %d/%d XXencode samples from uue corpus dir", ok, len(samples))
}
