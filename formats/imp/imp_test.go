package imp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	impGoldenB64 = "H4sIAEeD1WEC//P0DeDyZGBgYGRAgFIglmdABbx7PH0DfDwYCpgYjBgYmME6ohQsFBgMgOIP+betA1IurgwfWRh8GBQ4MgQZGAJqDRvW3ypn+qfF//D2q30uDg1bxYKm5n9ilWYGABK7H3h1AAAA"
	impM0B64     = "H4sIAAAAAAAA//L0DeCawczAwMyAAP+ZGRjykAUYGBium3r6Bvh4MFyQZjjByHCCgYGBnSFK4fsqBkdHR72QiBDHYQJm2O7WgPg0wIthAwuDFRMDAydDlELrTwYPVx8ff5BfQzJSFQpLM5OzFZKK8svzFNLyKxSySnMLihXyy1KLFEoyUhVyEqsqFVLy0xUMDI2MTUzNzC0sFXm5RjWOcI2FPd3LoamLmcEBkus4GKIU+OQYQjz9IkGJKyIy6u0PzVpP3wAXV4ZAQYZDDAocGYIMDAG1hg3rb5XP+qFlXLFbc59LAYPpX53Yygn6ecf0fri+CDEJ2cfqxviHdUfDvh3JPiU/p3P8NH5m7NVx6sSJ/yJ3OH+I/8hi2VHr/PK3qtMfmZq57q5Bfp+jMwABAAD//7bc74P/AwAA"
	impM1B64     = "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"
	impM2B64     = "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"
	impBWTB64    = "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"
)

func TestIMPAllModes(t *testing.T) {
	f := &Format{}

	gData := testutil.DecodeGzipBase64(t, impGoldenB64)
	gr := bytes.NewReader(gData)
	if pr := f.Probe(gr, int64(len(gData))); pr.Confidence != format.ConfidenceExact || pr.Variant != "IMP 1.1" {
		t.Fatalf("Probe(golden) = %+v, want Exact IMP 1.1", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(gr, int64(len(gData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(golden) error: %v", err)
	}
	if string(sink.Files["0"]) != "IMP" {
		t.Fatalf("golden '0' = %q, want IMP", string(sink.Files["0"]))
	}

	want3 := map[string]string{
		"AAA.TXT":   "70d3bf8b",
		"HELLO.TXT": "abfb20ce",
		"TINY.TXT":  "ade09975",
	}
	want4 := map[string]string{
		"AAA.TXT":   "70d3bf8b",
		"BIG.TXT":   "def68033",
		"HELLO.TXT": "abfb20ce",
		"RAND.BIN":  "3b6b6de4",
	}

	for _, tc := range []struct {
		name string
		b64  string
		want map[string]string
	}{
		{"Store_M0", impM0B64, want3},
		{"LZ77_M1", impM1B64, want4},
		{"LZ77Delta_M2", impM2B64, want4},
		{"BWT_Alg2", impBWTB64, want4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := testutil.DecodeGzipBase64(t, tc.b64)
			r := bytes.NewReader(data)
			if pr := f.Probe(r, int64(len(data))); pr.Confidence != format.ConfidenceExact {
				t.Fatalf("Probe = %+v, want Exact", pr)
			}
			entries, err := f.List(r, int64(len(data)), format.ExtractOptions{})
			if err != nil || len(entries) != len(tc.want) {
				t.Fatalf("List = (%d entries, %v), want %d", len(entries), err, len(tc.want))
			}
			sink := testutil.NewMemorySink()
			if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
				t.Fatalf("Extract error: %v", err)
			}
			for name, want := range tc.want {
				got, ok := sink.Files[name]
				if !ok {
					t.Fatalf("missing extracted file %q", name)
				}
				h := sha256.Sum256(got)
				if hex.EncodeToString(h[:4]) != want {
					t.Errorf("file %q sha256 = %s, want %s", name, hex.EncodeToString(h[:4]), want)
				}
			}
		})
	}
}

func TestIMPCorruptionAndTruncation(t *testing.T) {
	f := &Format{}
	data := testutil.DecodeGzipBase64(t, impM0B64)

	// Corrupt payload byte in stored archive -> CRC-32 mismatch.
	corrupt := append([]byte(nil), data...)
	corrupt[len(corrupt)/2] ^= 0xFF
	if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected CRC-32 error on corrupted payload")
	}

	// Corrupt header checksum.
	badHdr := append([]byte(nil), data...)
	badHdr[12] ^= 0xFF
	if pr := f.Probe(bytes.NewReader(badHdr), int64(len(badHdr))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone for corrupted header, got %+v", pr)
	}

	gData := testutil.DecodeGzipBase64(t, impGoldenB64)
	for n := 0; n < len(gData); n++ {
		r := bytes.NewReader(gData[:n])
		_ = f.Probe(r, int64(n))
		_, _ = f.List(r, int64(n), format.ExtractOptions{})
		_ = f.Extract(r, int64(n), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}

const impNestedB64 = "H4sIAAAAAAAEAPP0DeDawcDAwM6AAFGMDAx9DKhA4J+nb4CPB0OgCIMAowLHAaYaQQ0GXSYFIQbVQEfByEArUV5R9epqcSb1YGfh6OAIjZb2qvwZ6xc+2HcohqFh06oJC/oW9DS1PNg+oc2MT6yNRW+ZnF48X2bUYsuF+5nehEdE/mKcwlrvcfHm1RenZ25+uP1L0lrmo/sUL4WfyPjP5mSltGgRl327qaFp6Q9BkbOTZzAAXePiyhCoxWABdE2GIEONeos+G8eHbBYmgTVTFv/21ZurvZqL85+mou6tfU0X3rOfiL/U8qsNbM79puDar38MxRjebF/B//VevNKV8wefT5/qwuqa4voyxCSkztTmZjjn59BLW9yK6zoL7JWvrM53vSY4JXCCwJ+zFp/iVb+ES2bLanzT3T4/wOeJtQb3vzKzPHu3QBP/pF9CE+vcJs2an/2x2AYAgD8FzFoBAAA="

func TestIMPNestedDirectories(t *testing.T) {
	f := &Format{}
	data := testutil.DecodeGzipBase64(t, impNestedB64)
	r := bytes.NewReader(data)
	if pr := f.Probe(r, int64(len(data))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(nested) = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(nested) error: %v", err)
	}
	dirs := map[string]bool{}
	for _, e := range sink.Order {
		if e.IsDir {
			dirs[e.Name] = true
		}
	}
	for _, wantDir := range []string{"SUBA", "SUBB", "SUBB/DEEP"} {
		if !dirs[wantDir] {
			t.Fatalf("missing directory %q in %v", wantDir, dirs)
		}
	}
	for _, wantFile := range []string{"README.TXT", "SUBA/ALPHA.TXT", "SUBA/SAME.TXT", "SUBB/DEEP/SAME.TXT"} {
		if len(sink.Files[wantFile]) == 0 {
			t.Fatalf("missing extracted file %q", wantFile)
		}
	}
}
