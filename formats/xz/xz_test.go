package xz_test

import (
	"bytes"
	"encoding/base64"
	"testing"

	xzfmt "github.com/sourcekris/goExtract/formats/xz"
	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	// Real `xz -c` for "plain xz payload".
	xzPlainB64 = "/Td6WFoAAATm1rRGBMAUECEBFgAAAAAAAAAAAEEgRR8BAA9wbGFpbiB4eiBwYXlsb2FkAKwQDuQtKnyPAAEwELyTd+IftvN9AQAAAAAEWVo="
	// Real `tar | xz -c` containing "nested/file.txt" -> "inside txz".
	xzTarB64 = "/Td6WFoAAATm1rRGBMCFAYBQIQEWAAAAAAAAANsi+XPgJ/8AfV0ANxlKzh/yEXbFYLQg7aCH1YmbZj/t2n3SYJcNFBNMr29/vDQpP4Nm8QeJmwjKfGojnZNl7jfeOMCX7OMsCDkfp77eez2ci9+4g7RG/zJQgw/lclNQ+63bxPepoB2uGdGMwSJYfbMasjgJKVAJN4ZMiBVcFfcjb6Ts04MncgAAAAAAb9XfqKEIuIwAAaEBgFAAAK2nkK2xxGf7AgAAAAAEWVo="
)

func TestXZPlainAndCompoundTarXz(t *testing.T) {
	f := &xzfmt.Format{}

	// 1. Plain single-file .xz
	plain, err := base64.StdEncoding.DecodeString(xzPlainB64)
	if err != nil {
		t.Fatal(err)
	}
	r := bytes.NewReader(plain)
	sz := int64(len(plain))
	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact || pr.Variant != "xz" {
		t.Fatalf("Probe(plain) = %+v, want Exact xz", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{OriginalName: "doc.txt.xz"}); err != nil {
		t.Fatalf("Extract(plain) error: %v", err)
	}
	if string(sink.Files["doc.txt"]) != "plain xz payload" {
		t.Fatalf("got %q, want plain xz payload", string(sink.Files["doc.txt"]))
	}

	// 2. Compound .tar.xz extracted in one step
	txz, err := base64.StdEncoding.DecodeString(xzTarB64)
	if err != nil {
		t.Fatal(err)
	}
	tr := bytes.NewReader(txz)
	tsz := int64(len(txz))
	if pr := f.Probe(tr, tsz); pr.Confidence != format.ConfidenceExact || pr.Variant != "tar.xz" {
		t.Fatalf("Probe(txz) = %+v, want Exact tar.xz", pr)
	}
	ents, err := f.List(tr, tsz, format.ExtractOptions{})
	if err != nil || len(ents) != 1 || ents[0].Name != "nested/file.txt" {
		t.Fatalf("List(txz) = (%+v, %v), want [nested/file.txt]", ents, err)
	}
	sink = testutil.NewMemorySink()
	if err := f.Extract(tr, tsz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(txz) error: %v", err)
	}
	if string(sink.Files["nested/file.txt"]) != "inside txz" {
		t.Fatalf("got %q, want inside txz", string(sink.Files["nested/file.txt"]))
	}
}
