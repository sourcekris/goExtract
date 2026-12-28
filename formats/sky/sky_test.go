package sky

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	skyGoldenB64 = "H4sIAAAAAAAEANvjIMDAyMDMAAJTZDSBJIgtwqkZosDAEOwdyWDAgAKYQYIAxwNiCzUAAAA="
	skyAllB64    = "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"
)

func TestSKYGoldenAndMultiFile(t *testing.T) {
	f := &Format{}

	gData := testutil.DecodeGzipBase64(t, skyGoldenB64)
	gr := bytes.NewReader(gData)
	if pr := f.Probe(gr, int64(len(gData))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(golden) = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(gr, int64(len(gData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(golden) error: %v", err)
	}
	if string(sink.Files["0"]) != "SKY" {
		t.Fatalf("golden '0' = %q, want SKY", string(sink.Files["0"]))
	}

	allData := testutil.DecodeGzipBase64(t, skyAllB64)
	ar := bytes.NewReader(allData)
	if pr := f.Probe(ar, int64(len(allData))); pr.Confidence != format.ConfidenceExact || pr.Variant != "SKY 1.0" {
		t.Fatalf("Probe(all) = %+v, want Exact SKY 1.0", pr)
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

func TestSKYCorruptionAndTruncation(t *testing.T) {
	f := &Format{}
	data := testutil.DecodeGzipBase64(t, skyGoldenB64)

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

func TestSKYSFXTrailingOffsetTrailer(t *testing.T) {
	f := &Format{}
	gData := testutil.DecodeGzipBase64(t, skyGoldenB64)
	// SKY -je appends a 4-byte LE uint32 stub offset trailer at EOF.
	withTrailer := append(append([]byte(nil), gData...), 0x32, 0x45, 0x00, 0x00)
	r := bytes.NewReader(withTrailer)
	if pr := f.Probe(r, int64(len(withTrailer))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(with 4B SFX trailer) = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(withTrailer)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(with 4B SFX trailer) error: %v", err)
	}
	if string(sink.Files["0"]) != "SKY" {
		t.Fatalf("golden '0' = %q, want SKY", string(sink.Files["0"]))
	}
}
