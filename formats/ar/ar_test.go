package ar_test

import (
	"bytes"
	"fmt"
	"testing"

	arfmt "github.com/sourcekris/goExtract/formats/ar"
	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func writeAREntry(buf *bytes.Buffer, name string, data []byte) {
	fmt.Fprintf(buf, "%-16s%-12d%-6d%-6d%-8o%-10d`\n", name, 1700000000, 0, 0, 0o100644, len(data))
	buf.Write(data)
	if len(data)%2 == 1 {
		buf.WriteByte('\n')
	}
}

func TestARSysVGNUBSDAndDEB(t *testing.T) {
	f := &arfmt.Format{}

	var buf bytes.Buffer
	buf.WriteString("!<arch>\n")
	// Symbol table (must be skipped)
	writeAREntry(&buf, "/", []byte{0, 0, 0, 0})
	// GNU long filename table
	writeAREntry(&buf, "//", []byte("very_long_gnu_filename.txt/\n"))
	// Standard SysV member
	writeAREntry(&buf, "debian-binary", []byte("2.0\n"))
	// GNU long name reference at offset 0
	writeAREntry(&buf, "/0", []byte("gnu payload"))
	// BSD extended filename (#1/<len>)
	bsdName := "bsd_long_name.dat"
	bsdPayload := append([]byte(bsdName), []byte("bsd data!")...)
	writeAREntry(&buf, fmt.Sprintf("#1/%d", len(bsdName)), bsdPayload)

	r := bytes.NewReader(buf.Bytes())
	sz := int64(buf.Len())
	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact || pr.Variant != "DEB" {
		t.Fatalf("Probe = %+v, want Exact DEB", pr)
	}
	ents, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil || len(ents) != 3 {
		t.Fatalf("List = (%d, %v), want 3", len(ents), err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if string(sink.Files["debian-binary"]) != "2.0\n" {
		t.Fatalf("debian-binary = %q", string(sink.Files["debian-binary"]))
	}
	if string(sink.Files["very_long_gnu_filename.txt"]) != "gnu payload" {
		t.Fatalf("gnu = %q", string(sink.Files["very_long_gnu_filename.txt"]))
	}
	if string(sink.Files["bsd_long_name.dat"]) != "bsd data!" {
		t.Fatalf("bsd = %q", string(sink.Files["bsd_long_name.dat"]))
	}
}
