package compress_test

import (
	"archive/tar"
	"bytes"
	"compress/flate"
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

func TestCompressQuasijarusAndCompoundTar(t *testing.T) {
	f := &compfmt.Format{}

	// 1. Standalone Quasijarus (1F A1 + raw DEFLATE)
	plain := []byte("Quasijarus strong compress test payload!\n")
	var qz bytes.Buffer
	qz.Write([]byte{0x1f, 0xa1})
	fw, _ := flate.NewWriter(&qz, flate.DefaultCompression)
	_, _ = fw.Write(plain)
	_ = fw.Close()

	r := bytes.NewReader(qz.Bytes())
	if pr := f.Probe(r, int64(qz.Len())); pr.Confidence < format.ConfidenceHeuristic {
		t.Fatalf("Quasijarus Probe = %+v", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(qz.Len()), sink, format.ExtractOptions{OriginalName: "note.txt.Z"}); err != nil {
		t.Fatalf("Quasijarus Extract error: %v", err)
	}
	if !bytes.Equal(sink.Files["note.txt"], plain) {
		t.Fatalf("Quasijarus got %q want %q", sink.Files["note.txt"], plain)
	}

	// 2. Compound Quasijarus tar.Z
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	body := []byte("inside quasijarus tar")
	_ = tw.WriteHeader(&tar.Header{Name: "doc.txt", Mode: 0o644, Size: int64(len(body))})
	_, _ = tw.Write(body)
	_ = tw.Close()

	var qtar bytes.Buffer
	qtar.Write([]byte{0x1f, 0xa1})
	fw2, _ := flate.NewWriter(&qtar, flate.DefaultCompression)
	_, _ = fw2.Write(tarBuf.Bytes())
	_ = fw2.Close()

	rt := bytes.NewReader(qtar.Bytes())
	if pr := f.Probe(rt, int64(qtar.Len())); pr.Confidence < format.ConfidenceHeuristic || pr.Variant != "tar.Z" {
		t.Fatalf("Quasijarus tar Probe = %+v, want tar.Z", pr)
	}
	sink2 := testutil.NewMemorySink()
	if err := f.Extract(rt, int64(qtar.Len()), sink2, format.ExtractOptions{}); err != nil {
		t.Fatalf("Quasijarus tar Extract error: %v", err)
	}
	if !bytes.Equal(sink2.Files["doc.txt"], body) {
		t.Fatalf("Quasijarus tar doc.txt = %q", sink2.Files["doc.txt"])
	}
}

func TestCompressSCO1FA0(t *testing.T) {
	f := &compfmt.Format{}
	// Minimal valid LH5 stream: blockSize=4, pt_n=0/c=0, c_n=0/c='A', p_n=0/c=0, then blockSize=0.
	// Produces "AAAA" (4 literals of 'A'=65).
	var bits []byte
	var cur byte
	nb := 0
	put := func(v uint32, n int) {
		for i := n - 1; i >= 0; i-- {
			cur = (cur << 1) | byte((v>>uint(i))&1)
			nb++
			if nb == 8 {
				bits = append(bits, cur)
				cur = 0
				nb = 0
			}
		}
	}
	put(4, 16)  // block size = 4 symbols
	put(0, 5)   // pt_len count = 0
	put(0, 5)   // single pt symbol = 0
	put(0, 9)   // c_len count = 0
	put(65, 9)  // single c symbol = 'A'
	put(0, 4)   // p_len count = 0
	put(0, 4)   // single p symbol = 0
	put(0, 16)  // block size = 0 (EOF)
	if nb > 0 {
		bits = append(bits, cur<<uint(8-nb))
	}
	sco := append([]byte{0x1f, 0xa0}, bits...)

	r := bytes.NewReader(sco)
	if pr := f.Probe(r, int64(len(sco))); pr.Confidence < format.ConfidenceHeuristic {
		t.Fatalf("SCO Probe = %+v", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(sco)), sink, format.ExtractOptions{OriginalName: "sco.txt.Z"}); err != nil {
		t.Fatalf("SCO Extract error: %v", err)
	}
	if string(sink.Files["sco.txt"]) != "AAAA" {
		t.Fatalf("SCO got %q want AAAA", string(sink.Files["sco.txt"]))
	}
}
