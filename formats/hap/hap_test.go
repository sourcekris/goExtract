package hap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	goldenB64  = "H4sIADV/1WEC/5to7OHGgAB9GV7hzEh8BoU1m1RDQCIGyKKiHo4BAP8fW8c6AAAA"
	miniHapB64 = "H4sIAAAAAAAEAJto7OHGgAB9GV7hCkh8BgVp9lmxLUCGo15IRAiDCgMTAw9DgNj2s/v/+IpGKG0+HNCgdzxF7JqVZv8UhxwHsB7+/2BzWDDMAYk4Qc1hY+BnuCEakplXCVLLgKEWxIjSc/L0A6plAdrJIAoA5jGblKsAAAA="
)

func TestGolden(t *testing.T) {
	data := testutil.DecodeGzipBase64(t, goldenB64)
	f := &Format{}
	pr := f.Probe(bytes.NewReader(data), int64(len(data)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(data), int64(len(data)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if string(sink.Files["0"]) != "HAP" {
		t.Fatalf("content = %q, want %q", sink.Files["0"], "HAP")
	}
}

func TestMultiFileAndTruncation(t *testing.T) {
	raw := testutil.DecodeGzipBase64(t, miniHapB64)
	f := &Format{}

	pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "HAP 3.00" {
		t.Fatalf("Probe = %+v, want Exact HAP 3.00", pr)
	}

	want := map[string]string{
		"A.TXT": strings.Repeat("Hello from goExtract! ", 6),
		"B.TXT": "Tiny",
		"Z.BIN": "",
	}

	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != len(want) {
		t.Fatalf("List count = %d, want %d", len(entries), len(want))
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	for name, exp := range want {
		if string(sink.Files[name]) != exp {
			t.Errorf("file %q = %q, want %q", name, sink.Files[name], exp)
		}
	}

	// Prefix truncation safety.
	for trunc := 0; trunc < len(raw); trunc++ {
		tr := bytes.NewReader(raw[:trunc])
		_ = f.Probe(tr, int64(trunc))
		_ = f.Extract(tr, int64(trunc), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}

func TestHAPSizeLimitAndStreamOverrun(t *testing.T) {
	// Huge origSize must return ErrSizeLimitExceeded immediately instead of hanging in PPM loop.
	if _, err := decodeLearned([]byte{0x01, 0x02, 0x03, 0x04}, 0x7FFFFFFF); !errors.Is(err, archiveutil.ErrSizeLimitExceeded) {
		t.Fatalf("decodeLearned huge origSize err = %v, want ErrSizeLimitExceeded", err)
	}

	// Truncated compressed stream claiming a larger valid origSize must fail on bitstream overrun
	// rather than fabricating thousands of zero-bit-padded garbage bytes.
	var twoBytes [2]byte
	binary.LittleEndian.PutUint16(twoBytes[:], 0x1234)
	if _, err := decodeLearned(twoBytes[:], 4096); err == nil {
		t.Fatalf("expected decodeLearned to fail on truncated 2-byte payload for 4096-byte output")
	}
}
