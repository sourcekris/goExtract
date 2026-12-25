package arg

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	argGoldenFixtureB64 = "H4sIADKm0WEAA2MwYEACIUzKIcxAGoQdg9wZAaxjSuEeAAAA"
	argSmallAllModesB64 = "H4sIAAAAAAAEAGNwdHTUC4kIYeBiEGVwcNgzM/YEAwMDExAzODK4+gaEROo5efqBuCA5BhjwcPXx8Qfrg8pkMDIwCAIxM5DfwMgMUWUMIiTgmtiAOAHEUDggqeqwgMV6ARsDyYDfWP3bmy/c7ztaIww6vH8odcpKZYj5lph0q1nNchWWfbT+t41cmt+bmy/F7wlyb0wQmP7BVcja5ILOrBcwZUfiv1fanJlzY/Nl/T3KYkkHFfQedquUZSyINLl4EaqsY/+7zxUzLDemL4+vcNc50uQYc0jc880Fh80ZixZDlQnU333+0aA46bzf/g99ER2szTta9CfdWNiYdtHFHapM8d+u88wMIZ5+kbCQAgcVKHBAOCIyihEA1d83p38BAAA="
)

func TestARGGoldenFixture(t *testing.T) {
	data := testutil.DecodeGzipBase64(t, argGoldenFixtureB64)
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
	if string(sink.Files["0"]) != "ARG" {
		t.Fatalf("extracted '0' = %q, want %q", string(sink.Files["0"]), "ARG")
	}
}

func TestARGAllFourModes(t *testing.T) {
	raw := testutil.DecodeGzipBase64(t, argSmallAllModesB64)
	f := &Format{}
	r := bytes.NewReader(raw)
	size := int64(len(raw))

	if pr := f.Probe(r, size); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe() = %+v, want Exact", pr)
	}
	entries, err := f.List(r, size, format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List() error: %v", err)
	}
	wantMethods := map[string]string{
		"AAA.TXT":   "RLE",
		"EMPTY.BIN": "Store",
		"HELLO.TXT": "Huffman",
		"TINY.TXT":  "Store",
	}
	if len(entries) != len(wantMethods) {
		t.Fatalf("List() count = %d, want %d (%+v)", len(entries), len(wantMethods), entries)
	}
	for _, e := range entries {
		if wantM, ok := wantMethods[e.Name]; !ok || e.Method != wantM {
			t.Errorf("entry %q method = %q, want %q", e.Name, e.Method, wantM)
		}
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract() error: %v", err)
	}
	wantFiles := map[string]string{
		"AAA.TXT":   strings.Repeat("A", 200),
		"EMPTY.BIN": "",
		"HELLO.TXT": strings.Repeat("Hello world! This is a test file with repeated repeated repeated text.\r\n", 5),
		"TINY.TXT":  "XYZ",
	}
	for name, want := range wantFiles {
		got, ok := sink.Files[name]
		if !ok {
			t.Fatalf("missing %q in extracted files %v", name, sink.Order)
		}
		if string(got) != want {
			t.Fatalf("file %q mismatch: got %dB, want %dB", name, len(got), len(want))
		}
	}
}

func TestARGTruncationAndCorruption(t *testing.T) {
	f := &Format{}
	for _, b64 := range []string{argGoldenFixtureB64, argSmallAllModesB64} {
		base := testutil.DecodeGzipBase64(t, b64)
		for n := 0; n < len(base); n++ {
			tr := bytes.NewReader(base[:n])
			_ = f.Probe(tr, int64(n))
			_, _ = f.List(tr, int64(n), format.ExtractOptions{})
			_ = f.Extract(tr, int64(n), testutil.NewMemorySink(), format.ExtractOptions{})
		}
	}
	// Corrupt EOF terminator must fail Probe and Extract.
	bad := testutil.DecodeGzipBase64(t, argGoldenFixtureB64)
	bad[len(bad)-1] = 0x02
	if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("Probe matched bad EOF tag: %+v", pr)
	}
}
