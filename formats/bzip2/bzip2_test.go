package bzip2_test

import (
	"bytes"
	"encoding/base64"
	"testing"

	bz2fmt "github.com/sourcekris/goExtract/formats/bzip2"
	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	// Real bzip2-compressed GNU tar containing "hi.txt" -> "hello tar\n".
	tarBz2B64 = "QlpoOTFBWSZTWT1MNvYAAHh7hMIQAEBAAX+AABBibJ5AAACACCAAdQlU8keo0Aep6gAElT1GgGgAPSaT9e5qUIK4AJGUDKI1RhQkgZ2KWZ/KrSsUNQoiE9FyeGpIZJ2CyGExatJCjnP2yuVS68HJHJ9PuX09IpIPxdyRThQkD1MNvYA="
)

func TestBZip2CompoundTarBz2(t *testing.T) {
	f := &bz2fmt.Format{}
	data, err := base64.StdEncoding.DecodeString(tarBz2B64)
	if err != nil {
		t.Fatal(err)
	}
	r := bytes.NewReader(data)
	sz := int64(len(data))

	pr := f.Probe(r, sz)
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "tar.bz2" {
		t.Fatalf("Probe = %+v, want Exact tar.bz2", pr)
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
