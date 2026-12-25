package hyp

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	goldenB64  = "H4sIANuB1WEC/5MKDlFjZmBgAGHRLaohLiwMDAqMBh6RAQDLJ+UsGgAAAA=="
	miniHypB64 = "H4sIAAAAAAAEAJPyCFDTYGBgKAFiafZZsRoSXD0KnMGhTjHOeiERISaKc9zadjzWOnjnwodj00xzZplqRxoys/xQbFTxnKQi/6Hsyf//3h/lGaSAxigBjWiBGiPc+vyWAqsjyAgdxQlubFuLzCx5mn1bZ37lZufPu7wndO0PYYXk//+3JzX9Z5AKDlFjAWpkgWo24mZgUGB1AmkOycyrBAAN29C6owAAAA=="
)

func TestGolden(t *testing.T) {
	data := testutil.DecodeGzipBase64(t, goldenB64)
	f := &Format{}
	pr := f.Probe(bytes.NewReader(data), int64(len(data)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(data), int64(len(data)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if string(sink.Files["0"]) != "HYP" {
		t.Fatalf("content = %q, want %q", sink.Files["0"], "HYP")
	}
}

func TestMultiFileSubdirAndChecksum(t *testing.T) {
	raw := testutil.DecodeGzipBase64(t, miniHypB64)
	f := &Format{}

	pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "Hyper 2.6" {
		t.Fatalf("Probe = %+v, want Exact Hyper 2.6", pr)
	}

	want := map[string]string{
		"A.TXT":     strings.Repeat("Hello from goExtract! ", 6),
		"B.TXT":     "Tiny",
		"SUB/C.TXT": strings.Repeat("Nested subdir content 12345! ", 4),
	}

	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != len(want) {
		t.Fatalf("List count = %d, want %d", len(entries), len(want))
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	for name, exp := range want {
		if string(sink.Files[name]) != exp {
			t.Errorf("file %q = %q, want %q", name, sink.Files[name], exp)
		}
	}

	// Corrupt a payload byte and verify Hyper 2.6 checksum mismatch is caught.
	corrupt := append([]byte(nil), raw...)
	corrupt[len(corrupt)-1] ^= 0xFF
	if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected checksum mismatch error on corrupted archive")
	}

	// Prefix truncation safety.
	for trunc := 0; trunc < len(raw); trunc++ {
		tr := bytes.NewReader(raw[:trunc])
		_ = f.Probe(tr, int64(trunc))
		_ = f.Extract(tr, int64(trunc), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}
