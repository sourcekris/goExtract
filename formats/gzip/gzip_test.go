package gzip_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"testing"

	gzipfmt "github.com/sourcekris/goExtract/formats/gzip"
	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func TestGzipPlainAndCompoundTarGz(t *testing.T) {
	f := &gzipfmt.Format{}

	// 1. Plain single-file .gz with FNAME header
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	gw.Header.Name = "notes.txt"
	_, _ = gw.Write([]byte("plain gzip content"))
	_ = gw.Close()

	r := bytes.NewReader(gzBuf.Bytes())
	sz := int64(gzBuf.Len())
	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact || pr.Variant != "gzip" {
		t.Fatalf("Probe(plain) = %+v, want Exact gzip", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(plain) error: %v", err)
	}
	if string(sink.Files["notes.txt"]) != "plain gzip content" {
		t.Fatalf("got %q, want plain gzip content", string(sink.Files["notes.txt"]))
	}

	// 2. Compound .tar.gz extracted directly in one step
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	_ = tw.WriteHeader(&tar.Header{Name: "a/b.txt", Mode: 0o644, Size: 11})
	_, _ = tw.Write([]byte("inside tgz!"))
	_ = tw.Close()

	var tgzBuf bytes.Buffer
	gw2 := gzip.NewWriter(&tgzBuf)
	_, _ = gw2.Write(tarBuf.Bytes())
	_ = gw2.Close()

	tr := bytes.NewReader(tgzBuf.Bytes())
	tsz := int64(tgzBuf.Len())
	if pr := f.Probe(tr, tsz); pr.Confidence != format.ConfidenceExact || pr.Variant != "tar.gz" {
		t.Fatalf("Probe(tgz) = %+v, want Exact tar.gz", pr)
	}
	ents, err := f.List(tr, tsz, format.ExtractOptions{})
	if err != nil || len(ents) != 1 || ents[0].Name != "a/b.txt" {
		t.Fatalf("List(tgz) = (%+v, %v), want [a/b.txt]", ents, err)
	}
	sink = testutil.NewMemorySink()
	if err := f.Extract(tr, tsz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(tgz) error: %v", err)
	}
	if string(sink.Files["a/b.txt"]) != "inside tgz!" {
		t.Fatalf("tgz extracted = %q, want inside tgz!", string(sink.Files["a/b.txt"]))
	}
}
