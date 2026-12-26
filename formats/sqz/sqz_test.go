package sqz

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	sqzGoldenB64 = "H4sIAAAAAAAEAPPwCQ6MMmRgFvnFwMHAAMa+DEohCr+eqpbHGAQHhrq6RnmGMLMyeIAUMgAAnELYqi8AAAA="
	sqzAllB64    = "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"
	sqzM0B64     = "H4sIAAAAAAAEAPPwCQ6MMmRgllzEcIKBAYz9WGbFKsyw3a3h6OioFxIR4jhMgPQmBismBjAGe7Gwp3u5h6uPjz/IkyEZqQqFpZnJ2QpJRfnleQpp+RUKWaW5BcUK+WWpRQolQOmcxKpKhZT8dAUDQyNjE1MzcwtLRV6uUY0jXKNUDgMzMNcww3LO2x+atSGefpGgVBURGcXMyuABymMMAMmKazNqAwAA"
	sqzM1B64     = "H4sIAAAAAAAEAPPwCQ6MMmRglnzGyM3AwHACiP1YZsUqzLDdreHo6KgXEhHCwNEg8OF0/v/vDizSexhdgSqsmKCqCnu6l3u4+vj4g9U9NbNOqb/zvvL+5zWNEaaXBLTqXHiP7l+TytzAoGqhkfUnJ2Lt0XNJj16kfHu5QU/k4f51qXFlutpHiqQily+avEgj4f/xcwxSOQzMQBuYYe54+0OzNsTTLxJkQURklKQJIwfQcgVTqPS8raqfnTzdQbLstlMvJxifuZC888iv6Xv3R+euPNGp2Mb7s4fv44VYh+Y9JQwcEhzML968fX169eE9P6vqZCtrd/+2na+zt/aufezO6l11n358/2u3v2ZXXdXvTX8q6mv+xt9/Fndv3p9daz4u251/3C5ff/Lf5hk2N2wMqgyqNlQbVG+oMaj58eDJ8knzvCo1EdR8k+VnNT971VxCZXyY8sOrRtVOaD6nf8vyQ8EPwQK1QvNdll/U/ILGuKr51as2aH4IGmPS/JTlNzW/oTHuan73qr00vwSVUSc0v2X5Q80faIynmj+96oLmT0FhfJzyMXA4wO9/Ax8wszJ4gBI1AwC9RhJX2wIAAA=="
	sqzM4B64     = "H4sIAAAAAAAEAPPwCQ6MMmRglnzJws3AwHACiP1YZsUqzLDdreHo6KgXEhHCwNEgcOx0/scEJgfpAyxuQBVWTFBVhT3dyz1cfXz8weqeGnldSd715tj/2SlcD66dcFj5SaFcnDVxAVCHQHBT2/pjR7vuxDzT02vzz5vN9NBP+tea1eeOLq3oc/Y2+RJU4soj/72+sUAqh4EZqIEZ5pC3PzRrQzz9IkE2RERGSbawhAJtVzCFSs/bqvrZydMdJMtuO/VxgvGao8k7j/yavm/b7fyXJzoVLzaXHJArvBC0fXcDAwMTwwEGBQaGX9bVu1JvPrxXs9eeb2btftt956fF7fu3f9+bvXfrZ9bU2/uvv6+3f93cn3U2dn/+xr9/F3dv35/dOl+u5/54LpevP/l/KzO3QWIGj65j6waD7WziDIeeSER8/BGglSFqwjWL1ZdpWWOww8oFIReAAmYJKzez+s7QyjkYnMY12yDkZtOyM1DBBVq5jMEZXLMdQm4xLbsgatawcgtUMItrdkDIraZlV0TNFqzcyuq7QivXESJ4m2nZDVGzAyu3sfpu0MptDM7hmp0AFXywcjur7w6t3IPBeVyzC0JuNy27AxU8oJXHGFzANbsh5A7Tsgei5gwrd0AFi7hmTwi507Tsiai5wsqdrL4ntPIcIYI3WH0bsBD98sEOGi9YZRkWLxApYeprCLzAZcXoPlyF1osEHmBmZfAAZREGAETr/RUpAwAA"
)

func TestSQZGoldenAndModes(t *testing.T) {
	f := &Format{}

	gData := testutil.DecodeGzipBase64(t, sqzGoldenB64)
	gr := bytes.NewReader(gData)
	if pr := f.Probe(gr, int64(len(gData))); pr.Confidence != format.ConfidenceExact || pr.Variant != "HLSQZ1" {
		t.Fatalf("Probe(golden) = %+v, want Exact HLSQZ1", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(gr, int64(len(gData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(golden) error: %v", err)
	}
	if string(sink.Files["0"]) != "SQUEEZIT" {
		t.Fatalf("golden '0' = %q, want SQUEEZIT", string(sink.Files["0"]))
	}

	refSHA := map[string]string{
		"AAA.TXT":   "70d3bf8b",
		"BIG.TXT":   "def68033",
		"EMPTY.BIN": "e3b0c442",
		"HELLO.TXT": "abfb20ce",
		"RAND.BIN":  "3b6b6de4",
		"TINY.TXT":  "ade09975",
	}

	cases := []struct {
		name  string
		b64   string
		files []string
	}{
		{"all", sqzAllB64, []string{"AAA.TXT", "BIG.TXT", "EMPTY.BIN", "HELLO.TXT", "RAND.BIN", "TINY.TXT"}},
		{"store-m0", sqzM0B64, []string{"AAA.TXT", "HELLO.TXT", "TINY.TXT"}},
		{"lzss-m4", sqzM4B64, []string{"AAA.TXT", "HELLO.TXT", "TINY.TXT", "BIG.TXT"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := testutil.DecodeGzipBase64(t, tc.b64)
			r := bytes.NewReader(data)
			if pr := f.Probe(r, int64(len(data))); pr.Confidence != format.ConfidenceExact {
				t.Fatalf("Probe(%s) = %+v, want Exact", tc.name, pr)
			}
			entries, err := f.List(r, int64(len(data)), format.ExtractOptions{})
			if err != nil || len(entries) != len(tc.files) {
				t.Fatalf("List(%s) = (%d entries, %v), want %d", tc.name, len(entries), err, len(tc.files))
			}
			sink := testutil.NewMemorySink()
			if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
				t.Fatalf("Extract(%s) error: %v", tc.name, err)
			}
			for _, fn := range tc.files {
				got, ok := sink.Files[fn]
				if !ok {
					t.Fatalf("%s: missing %q", tc.name, fn)
				}
				h := sha256.Sum256(got)
				if hex.EncodeToString(h[:4]) != refSHA[fn] {
					t.Errorf("%s: %q sha256 = %s, want %s", tc.name, fn, hex.EncodeToString(h[:4]), refSHA[fn])
				}
			}
		})
	}
}

func TestSQZUnsupportedEncryptedCorruptionAndTruncation(t *testing.T) {
	f := &Format{}

	// Method 1 (older non-default SQZ codec) must fail cleanly.
	m1Data := testutil.DecodeGzipBase64(t, sqzM1B64)
	if err := f.Extract(bytes.NewReader(m1Data), int64(len(m1Data)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil || !strings.Contains(err.Error(), "unsupported compression method 1") {
		t.Fatalf("Extract(m1) err = %v, want unsupported compression method 1", err)
	}

	// Encrypted header flag (0x08) must fail cleanly.
	gData := testutil.DecodeGzipBase64(t, sqzGoldenB64)
	enc := append([]byte(nil), gData...)
	enc[7] |= sqzFlagEncrypted
	if err := f.Extract(bytes.NewReader(enc), int64(len(enc)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil || !strings.Contains(err.Error(), "encrypted") {
		t.Fatalf("Extract(encrypted) err = %v, want encrypted error", err)
	}

	// Payload corruption (byte inside stored "SQUEEZIT" payload) triggers CRC-32 mismatch.
	corrupt := append([]byte(nil), gData...)
	corrupt[31] ^= 0xFF
	if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected CRC error on corrupted payload")
	}

	for n := 0; n < len(gData); n++ {
		r := bytes.NewReader(gData[:n])
		_ = f.Probe(r, int64(n))
		_, _ = f.List(r, int64(n), format.ExtractOptions{})
		_ = f.Extract(r, int64(n), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}
