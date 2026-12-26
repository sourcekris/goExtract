package micrognosis

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	marGoldenB64 = "H4sIAAAAAAAEANs0TTcxw0CXh4GBgZsBAhQYGQ1ibRUYGP7/V2IYjGBZp5Lc0uUvby2+arOHAQDS+amywQAAAA=="
	marLH0B64    = "H4sIAAAAAAAEANuxXzcnw0D3BAMDAwiDgAIje2Jiol5JRUmJiwIDw///SgyDETgOE7BTCBwDzEAvMUO9psDIUZKZVwmKAusdCoM3CiIioxgAo5xXgkECAAA="
	marHF0B64    = "H4sIAAAAAAAEANthq5uRZqArx8DAcIIBAhQY2RMTE/VKKkoKSxUYGP7/V2IYjMDR8QTQbTgAw658sL8WMDIwWDFBNCgwcmak5uTkg3z2wU5h8PqMi5cLSCgoRnEZWHLBQUgIV2IViCHHxSUCEdIAsyAchoXq33K/Pn6V1O2f1f/gztf7K3zncNpPVVXfmPfensXQXWWz3+uOC5N/m/36+NXQdflW9w95Ve+vqJ1jmX9q0uQb28vnN0ksnhS5vPRIhuff2bUVv2Ysunxr8Q9z2/JXwulM/k89Pd9E7z5/kCfwpM7lXY9MVP6d3ben1icw823gH+l5u79ybm5U/7RkyTfdu88ftGk8mZZ5t1BKqD7tfpzdMo0t31b84z0f+6vl5oHJP4OCqsXeff7gLFLkbfJuRy+n/eb89fLBIlHVIfVsz9f9dcp54PlnpaZtd3nlD8UuS9VZ5TFuLfNvbr/ev7JL13aVfXPx9bqFZgUq/0KmzDu6e88fgaMyk85ar1N28n9z+/XxK0fF5l2VP7jz9f6A2RZC9Vpe/kl379VxJPV5ps29LkitAApgAACAIGJiNQMAAA=="
	marARIB64    = "H4sIAAAAAAAEANthpptYlKnLwcDAcIIBAhQY2RMTE/VKKkqmKygwMPz/r8QwGIGj4wmG2AMMDLvSwT6Yx8jAYMUEkVJg5MxIzcnJB/mB+bnC4PUDFy8XkFBQjOIysOSCg5AQrsQqEEOOi0sEIqQBZkE4DKkWmz9NXC/y2JrBOuHE0Zup7knXV8e5RuRnLz4a57n38h9TjYZzbbe23FF585chP9W4TV45K7LMXXZh+t5pLKclFnaW6YmqGeR1yjBnizv93uz7UGTdvDeOM07/qDR9391c7xw7Y5Gi0RXXpaz81zmPXtB6GB29PWDSlEJv0+AlI8eqS0nA6AEA7jdjIB0DAAA="
)

func TestMicrognosisGoldenAndMethods(t *testing.T) {
	f := &Format{}

	// 1. Golden fixture (-lzs-).
	gData := testutil.DecodeGzipBase64(t, marGoldenB64)
	gr := bytes.NewReader(gData)
	if pr := f.Probe(gr, int64(len(gData))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(golden) = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(gr, int64(len(gData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(golden) error: %v", err)
	}
	if string(sink.Files["0"]) != "MICRONOGSIS" {
		t.Fatalf("golden '0' = %q, want MICRONOGSIS", string(sink.Files["0"]))
	}

	// 2. Store (-lh0-), Huffman (-hf0-), and Arithmetic (-ari-) modes.
	cases := []struct {
		name string
		b64  string
		want map[string]string
	}{
		{"lh0_store", marLH0B64, map[string]string{"aaa.txt": "70d3bf8b", "tiny.txt": "ade09975"}},
		{"hf0_huff", marHF0B64, map[string]string{"aaa.txt": "70d3bf8b", "hello.txt": "abfb20ce"}},
		{"ari_arith", marARIB64, map[string]string{"aaa.txt": "70d3bf8b", "hello.txt": "abfb20ce"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := testutil.DecodeGzipBase64(t, tc.b64)
			r := bytes.NewReader(raw)
			if pr := f.Probe(r, int64(len(raw))); pr.Confidence != format.ConfidenceExact {
				t.Fatalf("Probe = %+v, want Exact", pr)
			}
			entries, err := f.List(r, int64(len(raw)), format.ExtractOptions{})
			if err != nil || len(entries) != len(tc.want) {
				t.Fatalf("List = (%d, %v), want %d", len(entries), err, len(tc.want))
			}
			ms := testutil.NewMemorySink()
			if err := f.Extract(r, int64(len(raw)), ms, format.ExtractOptions{}); err != nil {
				t.Fatalf("Extract error: %v", err)
			}
			for fn, wantHash := range tc.want {
				h := sha256.Sum256(ms.Files[fn])
				if hex.EncodeToString(h[:4]) != wantHash {
					t.Errorf("file %q sha256 = %s, want %s", fn, hex.EncodeToString(h[:4]), wantHash)
				}
			}
		})
	}
}

func TestMicrognosisCorruptionAndTruncation(t *testing.T) {
	f := &Format{}
	data := testutil.DecodeGzipBase64(t, marARIB64)

	corrupt := append([]byte(nil), data...)
	corrupt[len(corrupt)-1] ^= 0xFF
	if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected error on corrupted payload")
	}

	gData := testutil.DecodeGzipBase64(t, marGoldenB64)
	for n := 0; n < len(gData); n++ {
		r := bytes.NewReader(gData[:n])
		_ = f.Probe(r, int64(n))
		_, _ = f.List(r, int64(n), format.ExtractOptions{})
		_ = f.Extract(r, int64(n), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}
