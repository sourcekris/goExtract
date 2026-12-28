package compress_test

import (
	"bytes"
	"encoding/base64"
	"testing"

	compfmt "github.com/sourcekris/goExtract/formats/compress"
	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	// Real Unix compress (.Z) wrapping a V7 tar containing "hi.txt" -> "hello tar\n".
	v7TarZB64 = "H52QaNK4oIOHDoCDCBMqXMiwocOHECNKRAijIgwbNGgAsBjjRg0YGyt2/BjSoskYMgDEqDEjRsaLMmykrFjDxg2NICbq3Mmzp8+fQIMKHUq0qNGjSCOiKcOGzRsQdMLIUZC0qtWrWLNq3cq1q9evYMOKHUu2rNmzaNOqXcu2rdu3cOPKnUu3rt27ePPq3cu3r9+/gAMLHky4sOHDiBMrXsy4sePHkCNLnky5suXLmDNr3sy5s+fPoEOLHk26tOnTqFOrXs26tevXsGPLnk27tu3buHPr3s27t+/fwIMLH04c"
)

func TestCompressCompoundV7TarZ(t *testing.T) {
	f := &compfmt.Format{}
	data, err := base64.StdEncoding.DecodeString(v7TarZB64)
	if err != nil {
		t.Fatal(err)
	}
	r := bytes.NewReader(data)
	sz := int64(len(data))

	pr := f.Probe(r, sz)
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "tar.Z" {
		t.Fatalf("Probe = %+v, want Exact tar.Z", pr)
	}
	ents, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil || len(ents) != 1 || ents[0].Name != "hi.txt" {
		t.Fatalf("List = (%+v, %v), want [hi.txt]", ents, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if string(sink.Files["hi.txt"]) != "hello tar\n" {
		t.Fatalf("hi.txt = %q, want %q", string(sink.Files["hi.txt"]), "hello tar\n")
	}
}
