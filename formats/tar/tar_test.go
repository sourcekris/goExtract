package tar_test

import (
	"archive/tar"
	"bytes"
	"fmt"
	"testing"

	tarfmt "github.com/sourcekris/goExtract/formats/tar"
	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildV7Tar(name string, payload []byte) []byte {
	var hdr [512]byte
	copy(hdr[0:100], name)
	copy(hdr[100:108], fmt.Sprintf("%07o\x00", 0o644))
	copy(hdr[108:116], fmt.Sprintf("%07o\x00", 0))
	copy(hdr[116:124], fmt.Sprintf("%07o\x00", 0))
	copy(hdr[124:136], fmt.Sprintf("%011o\x00", len(payload)))
	copy(hdr[136:148], fmt.Sprintf("%011o\x00", 1700000000))
	for i := 148; i < 156; i++ {
		hdr[i] = ' '
	}
	hdr[156] = '0'
	var sum int
	for _, b := range hdr {
		sum += int(b)
	}
	copy(hdr[148:156], fmt.Sprintf("%06o\x00 ", sum))
	var out bytes.Buffer
	out.Write(hdr[:])
	out.Write(payload)
	if rem := len(payload) % 512; rem != 0 {
		out.Write(make([]byte, 512-rem))
	}
	out.Write(make([]byte, 1024))
	return out.Bytes()
}

func TestTarUSTARAndV7AndSymlinkSkip(t *testing.T) {
	f := &tarfmt.Format{}

	// 1. USTAR with nested directory and symlink
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Name: "dir/sub/file.txt", Mode: 0o644, Size: 5, Format: tar.FormatUSTAR})
	_, _ = tw.Write([]byte("hello"))
	_ = tw.WriteHeader(&tar.Header{Name: "badlink", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd", Format: tar.FormatUSTAR})
	_ = tw.Close()

	r := bytes.NewReader(buf.Bytes())
	sz := int64(buf.Len())
	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact || pr.Variant != "USTAR" {
		t.Fatalf("Probe(ustar) = %+v, want Exact USTAR", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(ustar) error: %v", err)
	}
	if string(sink.Files["dir/sub/file.txt"]) != "hello" {
		t.Fatalf("got %q, want hello", string(sink.Files["dir/sub/file.txt"]))
	}
	if _, ok := sink.Files["badlink"]; ok {
		t.Fatalf("symlink should have been skipped")
	}

	// 2. Classic V7 TAR (no ustar magic)
	v7 := buildV7Tar("sub/old.txt", []byte("vintage v7"))
	vr := bytes.NewReader(v7)
	vsz := int64(len(v7))
	if pr := f.Probe(vr, vsz); pr.Confidence != format.ConfidenceExact || pr.Variant != "V7" {
		t.Fatalf("Probe(v7) = %+v, want Exact V7", pr)
	}
	sink = testutil.NewMemorySink()
	if err := f.Extract(vr, vsz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(v7) error: %v", err)
	}
	if string(sink.Files["sub/old.txt"]) != "vintage v7" {
		t.Fatalf("v7 got %q, want vintage v7", string(sink.Files["sub/old.txt"]))
	}
}
