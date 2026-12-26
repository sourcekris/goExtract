package yac

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	yacGoldenB64 = "H4sIAAAAAAAEAEv478WQwMDAwMgwE0hEOjOA2Y/lgZTCB34GXICRIV9AM0SBgRnInt8FEjHYecC+4BD7sgZuHW5xCzsuhoY1ifUMDAAiqdhKYAAAAA=="
	yacAllB64    = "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"
)

func TestYACGoldenAndSolidMultiFile(t *testing.T) {
	f := &Format{}

	gData := testutil.DecodeGzipBase64(t, yacGoldenB64)
	gr := bytes.NewReader(gData)
	if pr := f.Probe(gr, int64(len(gData))); pr.Confidence != format.ConfidenceExact || pr.Variant != "YAC v1.00" {
		t.Fatalf("Probe(golden) = %+v, want Exact YAC v1.00", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(gr, int64(len(gData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(golden) error: %v", err)
	}
	if string(sink.Files["0"]) != "YAC" {
		t.Fatalf("golden '0' = %q, want YAC", string(sink.Files["0"]))
	}

	allData := testutil.DecodeGzipBase64(t, yacAllB64)
	ar := bytes.NewReader(allData)
	if pr := f.Probe(ar, int64(len(allData))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(all) = %+v, want Exact", pr)
	}
	entries, err := f.List(ar, int64(len(allData)), format.ExtractOptions{})
	if err != nil || len(entries) != 5 {
		t.Fatalf("List(all) = (%d entries, %v), want 5", len(entries), err)
	}
	sink = testutil.NewMemorySink()
	if err := f.Extract(ar, int64(len(allData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(all) error: %v", err)
	}
	wantSHA := map[string]string{
		"AAA.TXT":   "70d3bf8b",
		"BIG.TXT":   "def68033",
		"HELLO.TXT": "abfb20ce",
		"RAND.BIN":  "3b6b6de4",
		"TINY.TXT":  "ade09975",
	}
	for name, want := range wantSHA {
		got, ok := sink.Files[name]
		if !ok {
			t.Fatalf("missing extracted file %q", name)
		}
		h := sha256.Sum256(got)
		if hex.EncodeToString(h[:4]) != want {
			t.Errorf("file %q sha256 = %s, want %s", name, hex.EncodeToString(h[:4]), want)
		}
	}
}

func TestYACCorruptionAndTruncation(t *testing.T) {
	f := &Format{}
	data := testutil.DecodeGzipBase64(t, yacGoldenB64)

	corrupt := append([]byte(nil), data...)
	corrupt[80] ^= 0xFF
	if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected CRC-16 error on corrupted payload")
	}

	hdrCorrupt := append([]byte(nil), data...)
	hdrCorrupt[10] ^= 0xFF
	if err := f.Extract(bytes.NewReader(hdrCorrupt), int64(len(hdrCorrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected header CRC-16 error on corrupted header")
	}

	for n := 0; n < len(data); n++ {
		r := bytes.NewReader(data[:n])
		_ = f.Probe(r, int64(n))
		_, _ = f.List(r, int64(n), format.ExtractOptions{})
		_ = f.Extract(r, int64(n), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}
