package xie

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	xieGoldenB64 = "H4sIAAAAAAAEAPMN5mNiZWBgAGFGAwYE8I0I9nQFAK8Bp9oeAAAA"
	xieAllB64    = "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"
)

func TestXIEGoldenAndMultiFile(t *testing.T) {
	f := &Format{}

	gData := testutil.DecodeGzipBase64(t, xieGoldenB64)
	gr := bytes.NewReader(gData)
	if pr := f.Probe(gr, int64(len(gData))); pr.Confidence != format.ConfidenceExact || pr.Variant != "MSXiE v1.4" {
		t.Fatalf("Probe(golden) = %+v, want Exact MSXiE v1.4", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(gr, int64(len(gData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(golden) error: %v", err)
	}
	if string(sink.Files["0"]) != "MXSIE" {
		t.Fatalf("golden '0' = %q, want MXSIE", string(sink.Files["0"]))
	}

	allData := testutil.DecodeGzipBase64(t, xieAllB64)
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

func TestXIECorruptionAndTruncation(t *testing.T) {
	f := &Format{}
	data := testutil.DecodeGzipBase64(t, xieGoldenB64)

	badMagic := append([]byte(nil), data...)
	badMagic[0] ^= 0xFF
	if err := f.Extract(bytes.NewReader(badMagic), int64(len(badMagic)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected error on bad magic")
	}

	// Corrupt inner original-size prefix of compressed LH5 member (BIG.TXT, offset 25+200+25=250) in XIE_ALL.XIE.
	allData := testutil.DecodeGzipBase64(t, xieAllB64)
	badInner := append([]byte(nil), allData...)
	badInner[250] ^= 0xFF
	if err := f.Extract(bytes.NewReader(badInner), int64(len(badInner)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected error on mismatched inner size")
	}

	for n := 0; n < len(data); n++ {
		r := bytes.NewReader(data[:n])
		_ = f.Probe(r, int64(n))
		_, _ = f.List(r, int64(n), format.ExtractOptions{})
		_ = f.Extract(r, int64(n), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}
