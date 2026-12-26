package zpk

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	zpkGoldenB64 = "H4sIAAAAAAAEAGOMCvBmZPjTfSuRkcGAAQmoC2mGMANpfiCOUUGWAYkysGh4qm4zc5rBeIKRAQCwv2oFRAAAAA=="
	zpkAllB64    = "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"
)

func TestZPKGoldenAndMultiFile(t *testing.T) {
	f := &Format{}

	gData := testutil.DecodeGzipBase64(t, zpkGoldenB64)
	gr := bytes.NewReader(gData)
	if pr := f.Probe(gr, int64(len(gData))); pr.Confidence != format.ConfidenceExact || pr.Variant != "ZPK v1" {
		t.Fatalf("Probe(golden) = %+v, want Exact ZPK v1", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(gr, int64(len(gData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(golden) error: %v", err)
	}
	if string(sink.Files["0"]) != "ZPK" {
		t.Fatalf("golden '0' = %q, want ZPK", string(sink.Files["0"]))
	}

	allData := testutil.DecodeGzipBase64(t, zpkAllB64)
	ar := bytes.NewReader(allData)
	if pr := f.Probe(ar, int64(len(allData))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(all) = %+v, want Exact", pr)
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

func TestZPKCorruptionAndTruncation(t *testing.T) {
	f := &Format{}
	data := testutil.DecodeGzipBase64(t, zpkGoldenB64)

	// Flip last compressed payload byte (right before 2-byte numFiles trailer).
	corrupt := append([]byte(nil), data...)
	corrupt[len(corrupt)-3] ^= 0xFF
	if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected CRC-16 or decode error on corrupted payload")
	}

	// Corrupt 2-byte trailer file count.
	corruptTrl := append([]byte(nil), data...)
	corruptTrl[len(corruptTrl)-1] ^= 0xFF
	if err := f.Extract(bytes.NewReader(corruptTrl), int64(len(corruptTrl)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected error on corrupted trailer count")
	}

	for n := 0; n < len(data); n++ {
		r := bytes.NewReader(data[:n])
		_ = f.Probe(r, int64(n))
		_, _ = f.List(r, int64(n), format.ExtractOptions{})
		_ = f.Extract(r, int64(n), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}
