package jrc

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	goldenB64  = "H4sIAH6J1WEC//MKSs7ILEs1NJBhYGAIqsm6lsgMZBhw+XkFOQMACEhvSxwAAAA="
	miniRegB64 = "H4sIAAAAAAAEAPMKSs7ILEs1NOhhYGAIUgvXz/YFMhz1QiJCuHxUJH3bDlc0nCkyn+3CVlwp8qHEUsIn3ZGjiZ21+VBiwY0aN3XR7mMJFzpCjGQFOl2VLnaoTLPU6D/1JOjFlVnWmhO8VYp+3JlnqzXhdIIDA8hsFqDZTmCz/UIy8ypBQkARhig9J08/Lj8ADEqGE4wAAAA="
	miniNocB64 = "H4sIAAAAAAAEAPMKSs7ILEs1NNjCwMAQpBaun90CZDjqhUSEcPl5pObk5CukFeXnKqTnu1aUFCUmlygq0FcU5CQWoJOcIE4KycyrBACIJRgmtAAAAA=="
	miniConB64 = "H4sIAAAAAAAEAPMKSs7ILEs1NJjDwMDgrBaun10JZHhBRPWSE0u4fFRFetKaPW+cMpTQZRC4NGHGOn3ThYoLmDh2rIjQYuo80qy54Ua+gGSf2+eMhnP5SvP42pU5e14oCrgvEdJUmRWoNc17mbDmkjZ31cmnUotu1hxLl1/g+6J4lcm3yaYLzmlM3mXza6rZQr+MzadcnFRYuiYsFlzxMOBSns2BBgYAc2YM05wAAAA="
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
	if string(sink.Files["0"]) != "JRC" {
		t.Fatalf("content = %q, want %q", sink.Files["0"], "JRC")
	}
}

func TestModesAndCodecs(t *testing.T) {
	wantA := strings.Repeat("Hello from goExtract! ", 6)
	wantB := "Tiny"

	cases := []struct {
		name      string
		b64       string
		wantVar   string
		wantFiles map[string]string
	}{
		{
			name:    "regular_lzw",
			b64:     miniRegB64,
			wantVar: "JRchive 1.0",
			wantFiles: map[string]string{
				"A.TXT": wantA,
				"B.TXT": wantB,
				"Z.BIN": "",
			},
		},
		{
			name:    "regular_stored",
			b64:     miniNocB64,
			wantVar: "JRchive 1.0",
			wantFiles: map[string]string{
				"A.TXT": wantA,
				"B.TXT": wantB,
			},
		},
		{
			name:    "concatenated_solid",
			b64:     miniConB64,
			wantVar: "JRchive 1.0 (concatenated)",
			wantFiles: map[string]string{
				"A.TXT": wantA,
				"B.TXT": wantB,
			},
		},
	}

	f := &Format{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := testutil.DecodeGzipBase64(t, tc.b64)
			pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
			if pr.Confidence != format.ConfidenceExact || pr.Variant != tc.wantVar {
				t.Fatalf("Probe = %+v, want Exact %q", pr, tc.wantVar)
			}
			entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
			if err != nil {
				t.Fatalf("List: %v", err)
			}
			if len(entries) != len(tc.wantFiles) {
				t.Fatalf("List count = %d, want %d", len(entries), len(tc.wantFiles))
			}
			sink := testutil.NewMemorySink()
			if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
				t.Fatalf("Extract: %v", err)
			}
			for name, exp := range tc.wantFiles {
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
		})
	}
}
