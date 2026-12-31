package qwk

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestQWK() []byte {
	var out bytes.Buffer
	// Block 0: copyright banner
	var blk0 [blockSize]byte
	for i := range blk0 {
		blk0[i] = ' '
	}
	copy(blk0[:], "Produced by Qmail...Copyright (c) 1987 by Sparkware.")
	out.Write(blk0[:])

	// Message 1 header (128 bytes)
	var hdr [blockSize]byte
	for i := range hdr {
		hdr[i] = ' '
	}
	copy(hdr[1:8], "42")
	copy(hdr[8:16], "01-04-92")
	copy(hdr[16:21], "12:34")
	copy(hdr[21:46], "ALL")
	copy(hdr[46:71], "SYSOP")
	copy(hdr[71:96], "Welcome!")
	copy(hdr[116:122], "2")
	hdr[122] = 0xe1
	binary.LittleEndian.PutUint16(hdr[123:125], 7)
	out.Write(hdr[:])

	// Message 1 body (128 bytes with 0xE3 QWK newline)
	var body [blockSize]byte
	for i := range body {
		body[i] = ' '
	}
	copy(body[:], "Line one\xe3Line two!")
	out.Write(body[:])
	return out.Bytes()
}

func TestQWKProbeListExtract(t *testing.T) {
	data := buildTestQWK()
	f := New()
	r := bytes.NewReader(data)
	sz := int64(len(data))

	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want ConfidenceExact", pr)
	}
	entries, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil || len(entries) != 1 || entries[0].Name != "0001_Welcome.txt" {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	got := string(sink.Files["0001_Welcome.txt"])
	if !strings.Contains(got, "From: SYSOP") || !strings.Contains(got, "Line one\nLine two!") {
		t.Fatalf("unexpected QWK message content:\n%s", got)
	}

	// Reject non-128-byte-multiple file.
	if pr := f.Probe(bytes.NewReader(data[:200]), 200); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone on unaligned QWK, got %+v", pr)
	}
}
