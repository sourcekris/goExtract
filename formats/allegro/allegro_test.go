package allegro

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildALLDatafile(objs []struct {
	name string
	typ  string
	data []byte
}) []byte {
	var out bytes.Buffer
	out.WriteString("ALL.")
	_ = binary.Write(&out, binary.BigEndian, uint32(len(objs)))
	for _, o := range objs {
		if o.name != "" {
			out.WriteString("propNAME")
			_ = binary.Write(&out, binary.BigEndian, uint32(len(o.name)))
			out.WriteString(o.name)
		}
		out.WriteString(o.typ)
		_ = binary.Write(&out, binary.BigEndian, uint32(len(o.data)))
		_ = binary.Write(&out, binary.BigEndian, uint32(len(o.data)))
		out.Write(o.data)
	}
	return out.Bytes()
}

func encodeLiteralsLZSS(raw []byte) []byte {
	var out bytes.Buffer
	for i := 0; i < len(raw); i += 8 {
		end := i + 8
		if end > len(raw) {
			end = len(raw)
		}
		out.WriteByte(0xff)
		out.Write(raw[i:end])
	}
	return out.Bytes()
}

func TestAllegroUncompressedAndNestedALL(t *testing.T) {
	inner := buildALLDatafile([]struct {
		name string
		typ  string
		data []byte
	}{
		{name: "SPRITE1", typ: "BMP ", data: []byte("BITMAPDATA")},
	})
	outer := buildALLDatafile([]struct {
		name string
		typ  string
		data []byte
	}{
		{name: "README", typ: "DATA", data: []byte("HELLO ALLEGRO")},
		{name: "SUBPACK", typ: "FILE", data: inner},
	})
	archive := append([]byte("slh."), outer...)

	f := New()
	r := bytes.NewReader(archive)
	size := int64(len(archive))

	pr := f.Probe(r, size)
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "Uncompressed" {
		t.Fatalf("Probe = %+v, want Exact Uncompressed", pr)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["README.data"]) != "HELLO ALLEGRO" {
		t.Fatalf("README.data = %q", sink.Files["README.data"])
	}
	if string(sink.Files["SUBPACK/SPRITE1.bmp"]) != "BITMAPDATA" {
		t.Fatalf("SUBPACK/SPRITE1.bmp = %q", sink.Files["SUBPACK/SPRITE1.bmp"])
	}
}

func TestAllegroCompressedStream(t *testing.T) {
	raw := []byte("RAW ALLEGRO PAYLOAD")
	archive := append([]byte("slh!"), encodeLiteralsLZSS(raw)...)

	f := New()
	r := bytes.NewReader(archive)
	size := int64(len(archive))

	pr := f.Probe(r, size)
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "LZSS" {
		t.Fatalf("Probe = %+v, want Exact LZSS", pr)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, format.ExtractOptions{OriginalName: "blob.dat"}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["blob.dat.out"]) != string(raw) {
		t.Fatalf("extracted = %q, want %q", sink.Files["blob.dat.out"], raw)
	}
}

func TestAllegroNegativeProbe(t *testing.T) {
	f := New()
	for _, bad := range [][]byte{
		[]byte("NOT_ALLEGRO"),
		[]byte("slh.NOPE\x00\x00\x00\x01"),
		[]byte("slh!"),
	} {
		if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
			t.Errorf("Probe(%q) = %+v, want None", bad, pr)
		}
	}
}
