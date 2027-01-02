package q

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const goldenQB64 = "H4sIAEke2WEC/3MJZkhkZOBiZjRgYGdgYJBq0gi52HHtzoRWBoaTOwBe/THfHQAAAA=="

func TestQProbeListExtract(t *testing.T) {
	f := &Format{}
	if f.ID() != "q" || f.Headerless() {
		t.Fatalf("unexpected metadata: id=%q headerless=%v", f.ID(), f.Headerless())
	}

	raw := testutil.DecodeGzipBase64(t, goldenQB64)
	r := bytes.NewReader(raw)
	sz := int64(len(raw))

	pr := f.Probe(r, sz)
	if pr.Confidence != format.ConfidenceExact || !strings.HasPrefix(pr.Variant, "v") {
		t.Fatalf("Probe = %+v, want Exact with vX.YY variant", pr)
	}
	entries, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil || len(entries) != 1 || entries[0].Name != "0" {
		t.Fatalf("List = (%+v, %v), want 1 entry '0'", entries, err)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if string(sink.Files["0"]) != "QUANTUM" {
		t.Fatalf("got %q, want %q", string(sink.Files["0"]), "QUANTUM")
	}
}

func TestQNegativeAndTruncated(t *testing.T) {
	f := &Format{}
	for _, bad := range [][]byte{
		nil,
		{},
		[]byte("DS\x00\x09"),                                         // too small
		[]byte("NO\x00\x09\x01\x00\x10\x000123456789012345"),         // bad magic
		[]byte("DS\x03\x00\x01\x00\x10\x00\x01a\x0001234567"),        // unsupported major version
		[]byte("DS\x00\x09\x00\x00\x10\x000123456789012345"),         // zero files
		[]byte("DS\x00\x09\x01\x00\x05\x00\x01a\x0001234567"),        // windowBits < 10
		[]byte("DS\x00\x09\x01\x00\x16\x00\x01a\x0001234567"),        // windowBits > 21
		[]byte("DS\x00\x09\x01\x00\x10\x00\x02\x01\x02\x0001234567"), // non-printable filename
	} {
		if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
			t.Errorf("Probe(%x) = %+v, want None", bad, pr)
		}
	}

	raw := testutil.DecodeGzipBase64(t, goldenQB64)
	trunc := raw[:12]
	if pr := f.Probe(bytes.NewReader(trunc), int64(len(trunc))); pr.Confidence != format.ConfidenceNone {
		t.Errorf("truncated Q probed as %+v, want None", pr)
	}
	if err := f.Extract(bytes.NewReader(trunc), int64(len(trunc)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Errorf("expected error on truncated Q header")
	}
}

func TestSembianceQ(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "quantum")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("corpus not present: %v", err)
	}
	f := &Format{}
	ok := 0
	skipped := 0
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, de.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", de.Name(), err)
		}
		r := bytes.NewReader(data)
		if pr := f.Probe(r, int64(len(data))); pr.Confidence == format.ConfidenceNone {
			// EXEDLL.PAK and SOUNDS.PAK in this corpus folder are not single-volume Q files.
			skipped++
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
	if ok < 8 {
		t.Errorf("extracted only %d quantum samples, want at least 8", ok)
	}
	t.Logf("extracted %d/%d quantum samples (%d non-Q skipped)", ok, len(entries), skipped)
}
