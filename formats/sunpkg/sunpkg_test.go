package sunpkg

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildNewcEntry(name string, mode uint32, data []byte) []byte {
	nameZ := append([]byte(name), 0)
	hdr := fmt.Sprintf("070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
		1, mode, 0, 0, 1, 1000000000, len(data), 0, 0, 0, 0, len(nameZ), 0)
	var b bytes.Buffer
	b.WriteString(hdr)
	b.Write(nameZ)
	for b.Len()%4 != 0 {
		b.WriteByte(0)
	}
	b.Write(data)
	for b.Len()%4 != 0 {
		b.WriteByte(0)
	}
	return b.Bytes()
}

func pad512(b []byte) []byte {
	rem := len(b) % 512
	if rem == 0 {
		return b
	}
	return append(b, make([]byte, 512-rem)...)
}

func buildTestSunPkg() []byte {
	var out bytes.Buffer
	hdr := "# PaCkAgE DaTaStReAm\nTESTpkg 1 4\n# end of header\n"
	out.Write(pad512([]byte(hdr)))

	// Stream 0: package metadata
	var s0 bytes.Buffer
	s0.Write(buildNewcEntry("TESTpkg/pkginfo", 0100644, []byte("PKG=TESTpkg\n")))
	s0.Write(buildNewcEntry("TRAILER!!!", 0, nil))
	out.Write(pad512(s0.Bytes()))

	// Stream 1: package payload
	var s1 bytes.Buffer
	s1.Write(buildNewcEntry("reloc", 0040755, nil))
	s1.Write(buildNewcEntry("reloc/hello.txt", 0100644, []byte("Hello Solaris!")))
	s1.Write(buildNewcEntry("TRAILER!!!", 0, nil))
	out.Write(pad512(s1.Bytes()))
	return out.Bytes()
}

func TestSunPkgProbeListExtract(t *testing.T) {
	data := buildTestSunPkg()
	f := New()
	r := bytes.NewReader(data)
	sz := int64(len(data))

	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want ConfidenceExact", pr)
	}
	entries, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil || len(entries) != 3 {
		t.Fatalf("List = (%+v, %v), want 3 entries", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["TESTpkg/pkginfo"]) != "PKG=TESTpkg\n" {
		t.Fatalf("pkginfo = %q", sink.Files["TESTpkg/pkginfo"])
	}
	if string(sink.Files["TESTpkg/reloc/hello.txt"]) != "Hello Solaris!" {
		t.Fatalf("hello.txt = %q", sink.Files["TESTpkg/reloc/hello.txt"])
	}

	// Reject plain CPIO without Solaris datastream header.
	if pr := f.Probe(bytes.NewReader(data[512:]), int64(len(data)-512)); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone on raw CPIO, got %+v", pr)
	}
}
