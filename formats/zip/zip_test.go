package zip_test

import (
	"archive/zip"
	"bytes"
	"testing"

	zipfmt "github.com/sourcekris/goExtract/formats/zip"
	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestZip(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	w1, err := zw.CreateHeader(&zip.FileHeader{Name: "hello.txt", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w1.Write([]byte("stored hello"))

	w2, err := zw.CreateHeader(&zip.FileHeader{Name: "sub/nested.txt", Method: zip.Deflate})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w2.Write(bytes.Repeat([]byte("deflated payload "), 50))

	// Symlink entry should be safely skipped.
	lh := &zip.FileHeader{Name: "evil_link"}
	lh.SetMode(0o777 | (1 << 27)) // os.ModeSymlink
	lw, _ := zw.CreateHeader(lh)
	_, _ = lw.Write([]byte("/etc/passwd"))

	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestZipStandardAndPreambleAndSFX(t *testing.T) {
	f := &zipfmt.Format{}
	raw := buildTestZip(t)

	for _, tc := range []struct {
		name        string
		data        []byte
		wantVariant string
	}{
		{"Standard", raw, "ZIP"},
		{"ZipApp", append([]byte("#!/usr/bin/env python3\n"), raw...), "ZIP (preamble)"},
		{"SFX", append(append([]byte("MZ"), make([]byte, 126)...), raw...), "ZIP SFX"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := bytes.NewReader(tc.data)
			sz := int64(len(tc.data))
			pr := f.Probe(r, sz)
			if pr.Confidence != format.ConfidenceExact || pr.Variant != tc.wantVariant {
				t.Fatalf("Probe = %+v, want Exact %q", pr, tc.wantVariant)
			}
			ents, err := f.List(r, sz, format.ExtractOptions{})
			if err != nil || len(ents) != 2 {
				t.Fatalf("List = (%d, %v), want 2", len(ents), err)
			}
			sink := testutil.NewMemorySink()
			if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
				t.Fatalf("Extract error: %v", err)
			}
			if string(sink.Files["hello.txt"]) != "stored hello" {
				t.Fatalf("hello.txt = %q", string(sink.Files["hello.txt"]))
			}
			if string(sink.Files["sub/nested.txt"]) != string(bytes.Repeat([]byte("deflated payload "), 50)) {
				t.Fatalf("sub/nested.txt mismatch")
			}
			if _, ok := sink.Files["evil_link"]; ok {
				t.Fatalf("symlink entry should have been skipped")
			}
		})
	}
}
