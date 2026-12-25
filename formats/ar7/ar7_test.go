package ar7

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	ar7GoldenFixtureB64 = "H4sIAFmj0WEAA9NxDDJXSNXNTczMSUzKSVVILErOyCxLtVIw0EssMuflUrRTqlMMVHJTclIMUQxUVFdUAUMYDYMuiqpAGKIYoFQDZINEUsuiebmA+lV4uQDvA252ZAAAAA=="
	ar7SmallMultiB64    = "H4sIAAAAAAAEAG2QXUsCURCG7xf2P/i+s7VBpaLtLhiYruIqyJJbGhbkmi5oqZRG4EX/vdmPi4IYzpkZmHnOw7loR14pudzO15v5yyYpzfeL1foraWjhzQ7bsibTwIA+RuzpPcUIS1hpaHeSV0V0ta+ywz5d+rzR+R4Huh0xZHrG0tQZnbQed+y/YSEHTtDktINnPtV1dwdf/HgWM0J7z54M07fl3IGVWGx4ssaYDmI5wuG328ImYIiYbQRVsXHLB0xeOZUYHX5M5N00KkfUlBGg9cu/nPtK8Mc+9y8X/tdppOamkbmHWBXup92z+FMcF8srJfcxLMj3SrYLkv0PuVKQwyzfIVJy9i+YiZezWaunTMs0fgAg4nVdlwEAAA=="
	ar7EmptyFileB64     = "H4sIAAAAAAAEANNxDDJXSNXNTczMSUzKSVVILErOyCxLtQIyzONTcwv0gDQvl6Knkp9ioJKbkpNiiGKgogoO6KKoqmig5KzkoWSmZK/kruSl5KcUDNQdpGQDEoWqAZJAMSAGAKq68Lx8AAAA"
)

func TestAR7GoldenFixture(t *testing.T) {
	data := testutil.DecodeGzipBase64(t, ar7GoldenFixtureB64)
	f := &Format{}
	r := bytes.NewReader(data)
	size := int64(len(data))

	pr := f.Probe(r, size)
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe() = %+v, want ConfidenceExact", pr)
	}
	entries, err := f.List(r, size, format.ExtractOptions{})
	if err != nil || len(entries) != 1 || entries[0].Name != "0" || entries[0].Size != 3 {
		t.Fatalf("List() = (%+v, %v), want 1 entry '0' size 3", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract() error: %v", err)
	}
	if string(sink.Files["0"]) != "AR7" {
		t.Fatalf("extracted '0' = %q, want %q", string(sink.Files["0"]), "AR7")
	}
}

func TestAR7MultiFileLH5AndEmpty(t *testing.T) {
	f := &Format{}
	wantHello := strings.Repeat("Hello world! This is a test file with repeated repeated repeated text.\r\n", 5)

	// Multi-file archive exercising both -lh5- and -lh0- methods.
	multi := testutil.DecodeGzipBase64(t, ar7SmallMultiB64)
	mr := bytes.NewReader(multi)
	if pr := f.Probe(mr, int64(len(multi))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(multi) = %+v, want Exact", pr)
	}
	entries, err := f.List(mr, int64(len(multi)), format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List(multi) error: %v", err)
	}
	haveLH5 := false
	for _, e := range entries {
		if e.Method == "-lh5-" {
			haveLH5 = true
		}
	}
	if !haveLH5 {
		t.Fatalf("expected at least one -lh5- entry in multi fixture, got %+v", entries)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(mr, int64(len(multi)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(multi) error: %v", err)
	}
	wantMulti := map[string]string{
		"in/aaa.txt":   strings.Repeat("A", 200),
		"in/hello.txt": wantHello,
		"in/tiny.txt":  "XYZ",
	}
	if len(sink.Files) != len(wantMulti) {
		t.Fatalf("Extract(multi) count = %d, want %d (got %v)", len(sink.Files), len(wantMulti), sink.Order)
	}
	for k, want := range wantMulti {
		got, ok := sink.Files[k]
		if !ok {
			// Fall back to case-insensitive lookup check to provide clear diagnostics.
			t.Fatalf("missing %q in extracted files %v", k, sink.Order)
		}
		if string(got) != want {
			t.Fatalf("file %q mismatch: got %dB, want %dB", k, len(got), len(want))
		}
	}

	// Empty 0-byte file archive.
	emp := testutil.DecodeGzipBase64(t, ar7EmptyFileB64)
	er := bytes.NewReader(emp)
	if pr := f.Probe(er, int64(len(emp))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(empty) = %+v, want Exact", pr)
	}
	empSink := testutil.NewMemorySink()
	if err := f.Extract(er, int64(len(emp)), empSink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(empty) error: %v", err)
	}
	if len(empSink.Files) != 1 {
		t.Fatalf("Extract(empty) count = %d, want 1", len(empSink.Files))
	}
	for name, b := range empSink.Files {
		if len(b) != 0 {
			t.Fatalf("empty entry %q has %d bytes, want 0", name, len(b))
		}
	}
}

func TestAR7EmailPreambleAndEpilogue(t *testing.T) {
	// Per AR7.DOC, arbitrary 7-bit email headers before ",..." and signatures
	// after "!$" must be ignored transparently.
	base := testutil.DecodeGzipBase64(t, ar7GoldenFixtureB64)
	wrapped := append([]byte("From: user@example.com\r\nSubject: test archive\r\n\r\n"), base...)
	wrapped = append(wrapped, []byte("-- \r\nSignature after archive\r\n")...)

	f := &Format{}
	r := bytes.NewReader(wrapped)
	size := int64(len(wrapped))

	if pr := f.Probe(r, size); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(wrapped) = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(wrapped) error: %v", err)
	}
	if string(sink.Files["0"]) != "AR7" {
		t.Fatalf("extracted '0' = %q, want %q", string(sink.Files["0"]), "AR7")
	}
}

func TestAR7TruncationSafety(t *testing.T) {
	f := &Format{}
	for _, b64 := range []string{ar7GoldenFixtureB64, ar7SmallMultiB64} {
		base := testutil.DecodeGzipBase64(t, b64)
		for n := 0; n < len(base); n++ {
			tr := bytes.NewReader(base[:n])
			_ = f.Probe(tr, int64(n))
			_, _ = f.List(tr, int64(n), format.ExtractOptions{})
			_ = f.Extract(tr, int64(n), testutil.NewMemorySink(), format.ExtractOptions{})
		}
	}
}
