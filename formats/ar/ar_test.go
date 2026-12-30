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

func TestAROldBinaryV7AndAtari(t *testing.T) {
	f := &arfmt.Format{}

	// 1. Old V7 little-endian binary ar (magic 0x65FF, 26-byte member headers).
	var v7 bytes.Buffer
	v7.Write([]byte{0x65, 0xff})
	writeV7 := func(name string, payload []byte) {
		var hdr [26]byte
		copy(hdr[0:14], name)
		hdr[14], hdr[15], hdr[16], hdr[17] = 0x10, 0x20, 0x30, 0x40
		hdr[22] = byte(len(payload))
		hdr[23] = byte(len(payload) >> 8)
		hdr[24] = byte(len(payload) >> 16)
		hdr[25] = byte(len(payload) >> 24)
		v7.Write(hdr[:])
		v7.Write(payload)
		if len(payload)%2 == 1 {
			v7.WriteByte(0)
		}
	}
	writeV7("hello.o", []byte("V7-obj!"))
	writeV7("two.o", []byte("1234"))

	r := bytes.NewReader(v7.Bytes())
	if pr := f.Probe(r, int64(v7.Len())); pr.Confidence < format.ConfidenceHeuristic {
		t.Fatalf("V7 Probe = %+v, want >= Heuristic", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(v7.Len()), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("V7 Extract failed: %v", err)
	}
	if string(sink.Files["hello.o"]) != "V7-obj!" || string(sink.Files["two.o"]) != "1234" {
		t.Fatalf("V7 files mismatch: %+v", sink.Files)
	}

	// 2. Old Atari/Sozobon big-endian binary ar (magic 0xFF65, 28-byte headers).
	var atari bytes.Buffer
	atari.Write([]byte{0xff, 0x65})
	var hdr [28]byte
	copy(hdr[0:14], "soz.o")
	hdr[22], hdr[23], hdr[24], hdr[25] = 0, 0, 0, 5
	atari.Write(hdr[:])
	atari.Write([]byte("ATARI"))
	atari.WriteByte(0)
	atari.Write([]byte{0, 0})

	ra := bytes.NewReader(atari.Bytes())
	if pr := f.Probe(ra, int64(atari.Len())); pr.Confidence < format.ConfidenceHeuristic {
		t.Fatalf("Atari Probe = %+v, want >= Heuristic", pr)
	}
	sink2 := testutil.NewMemorySink()
	if err := f.Extract(ra, int64(atari.Len()), sink2, format.ExtractOptions{}); err != nil {
		t.Fatalf("Atari Extract failed: %v", err)
	}
	if string(sink2.Files["soz.o"]) != "ATARI" {
		t.Fatalf("Atari payload = %q", string(sink2.Files["soz.o"]))
	}
}
