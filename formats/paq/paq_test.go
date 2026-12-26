package paq

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	paqGoldenB64 = "H4sIAAAAAAAEAFtgoauu1rN9HwMU2AExI4jBaMCAAGxQ/PTZkRsKYJH3GYK+td4ARZSJ2j4AAAA="
	paqAllB64    = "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"
)

func TestPAQGoldenAndMultiFile(t *testing.T) {
	f := &Format{}

	gData := testutil.DecodeGzipBase64(t, paqGoldenB64)
	gr := bytes.NewReader(gData)
	if pr := f.Probe(gr, int64(len(gData))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(golden) = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(gr, int64(len(gData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(golden) error: %v", err)
	}
	if string(sink.Files["0"]) != "OPAQUE" {
		t.Fatalf("golden '0' = %q, want OPAQUE", string(sink.Files["0"]))
	}

	allData := testutil.DecodeGzipBase64(t, paqAllB64)
	ar := bytes.NewReader(allData)
	if pr := f.Probe(ar, int64(len(allData))); pr.Confidence != format.ConfidenceExact || pr.Variant != "oPAQue v1.0" {
		t.Fatalf("Probe(all) = %+v, want Exact oPAQue v1.0", pr)
	}
	entries, err := f.List(ar, int64(len(allData)), format.ExtractOptions{})
	if err != nil || len(entries) != 6 {
		t.Fatalf("List(all) = (%d entries, %v), want 6", len(entries), err)
	}
	sink = testutil.NewMemorySink()
	if err := f.Extract(ar, int64(len(allData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(all) error: %v", err)
	}
	wantSHA := map[string]string{
		"AAA.TXT":   "70d3bf8b",
		"BIG.TXT":   "def68033",
		"EMPTY.BIN": "e3b0c442",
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

func TestPAQCorruptionAndTruncation(t *testing.T) {
	f := &Format{}
	data := testutil.DecodeGzipBase64(t, paqGoldenB64)

	corrupt := append([]byte(nil), data...)
	corrupt[len(corrupt)-1] ^= 0xFF
	if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected error on corrupted payload")
	}

	for n := 0; n < len(data); n++ {
		r := bytes.NewReader(data[:n])
		_ = f.Probe(r, int64(n))
		_, _ = f.List(r, int64(n), format.ExtractOptions{})
		_ = f.Extract(r, int64(n), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}
