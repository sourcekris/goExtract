package amg

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	amgGoldenFixtureB64  = "H4sIAJJT0WEAA1trpsQAA1NkNIEkMxC7TFYKUWBgcPR1ZzBgQAHMIEEAL2bLuTUAAAA="
	amgSmallSuperFastB64 = "H4sIAAAAAAAEAFtrpsQAA1NkcoBkBiMDg8OembEKHAx6egk6Hq4+Pv5A4ZCIEGYGBk+/GMYMRrmVlpY/uZ7+dLXU7OJSlJx5lAuIOrlUVx5V5cqcabmS6+lMVUku15WsKztVV2oWiJ1jMg2b8uJjUeAZqa5IZ8NsjTTeKTI6QEOBJsLsioiMYgjx9ItkQLYLqAAoPkVGDepCqFoQcPUNCAEpdvL0g6gFANXsJJ7KAAAA"
	amgSmallFastB64      = "H4sIAAAAAAAEAFtrpsQAA1NkCoBkBiMDg8OembEKDAx6egk6Hq4+Pv5A4ZCIEGYGBk+/GMYMRhFjYz6GVi9TNi6Gk8oMc5gZJjAfAOqSYWBv2HjH6+baxP0v7hn+/lD1IE9sg0OjxKFkP5/gww9OK127erX+T8m7aKnJx5YYZvJMkdEBGgw0FWZfRGQUQ4inXyQDsn1ABUBxADkHkyKoAAAA"
	amgSmallNormalB64    = "H4sIAAAAAAAEAFtrpsQAAdIMjr7uColFyRmZZakKyfm5ual5JQo5mXmpirxcU2QKgEoyGBkYHPbMjFVgYNDTS9DxcPXx8QcKh0SEMDMwePrFMCczirgYCQgozTH69ECeof28MkMCA8MdEMHA1sDoUHK52KR0y9ygoyt8K48GLnrs2XSz19ilp8Dx8dGUZ9vtmyuro9M07a2NvRmnyOQC9XxB2FcZUhni4uoawACxjx1sX3CoUwzzK0YREydBhoUWuYcNGNjaXwoyCDAwVIO9VMHAsElPKfraAvnLgStMmHffWnTLqiNU5lGKxInddj+X/q5l+HCklYEBAJNuATYEAQAA"
	amgEncryptedB64      = "H4sIAAAAAAAEAFtrpsQAA1NkCoBkBiMDg8OembEKLAwW9sxxHq4+Pv5A4ZCIEGYGBk+/GOZkRhEXIwEBpTlGnx7IM7SfV2ZIYGC4AyIY2BoYHUouF5uUbpkbdHSFb+XRwEWPPZtu9hq79BQ4Pj6a8my7fXNldXSapr21sTcjALSpS8p8AAAA"
)

func TestAMGGoldenFixture(t *testing.T) {
	data := testutil.DecodeGzipBase64(t, amgGoldenFixtureB64)
	f := &Format{}
	r := bytes.NewReader(data)
	size := int64(len(data))

	pr := f.Probe(r, size)
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "AMG 2.2" {
		t.Fatalf("Probe() = %+v, want Exact variant AMG 2.2", pr)
	}
	entries, err := f.List(r, size, format.ExtractOptions{})
	if err != nil || len(entries) != 1 || entries[0].Name != "0" || entries[0].Size != 3 {
		t.Fatalf("List() = (%+v, %v), want 1 entry '0' size 3", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract() error: %v", err)
	}
	if string(sink.Files["0"]) != "AMG" {
		t.Fatalf("extracted '0' = %q, want %q", string(sink.Files["0"]), "AMG")
	}
}

func TestAMGModesCommentsSubdirsAndDeleted(t *testing.T) {
	f := &Format{}
	wantHello := strings.Repeat("Hello world! This is a test file with repeated repeated repeated text.\r\n", 5)
	wantDeep := strings.Repeat("Nested directory file content repeated repeated!\r\n", 10)

	cases := []struct {
		name string
		b64  string
		want map[string]string
	}{
		{
			name: "SuperFast_ms",
			b64:  amgSmallSuperFastB64,
			want: map[string]string{
				"IN/HELLO.TXT": wantHello,
				"IN/TINY.TXT":  "XYZ",
				"IN/EMPTY.BIN": "",
			},
		},
		{
			name: "Fast_mf",
			b64:  amgSmallFastB64,
			want: map[string]string{
				"IN/HELLO.TXT": wantHello,
				"IN/TINY.TXT":  "XYZ",
			},
		},
		{
			name: "Normal_mn_Comment_Subdir_Deleted",
			b64:  amgSmallNormalB64,
			want: map[string]string{
				"IN/HELLO.TXT":    wantHello,
				"IN/SUB/DEEP.TXT": wantDeep,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := testutil.DecodeGzipBase64(t, tc.b64)
			r := bytes.NewReader(raw)
			size := int64(len(raw))

			if pr := f.Probe(r, size); pr.Confidence != format.ConfidenceExact {
				t.Fatalf("Probe() = %+v, want Exact", pr)
			}
			entries, err := f.List(r, size, format.ExtractOptions{})
			if err != nil {
				t.Fatalf("List() error: %v", err)
			}
			if len(entries) != len(tc.want) {
				t.Fatalf("List() count = %d, want %d (%+v)", len(entries), len(tc.want), entries)
			}
			sink := testutil.NewMemorySink()
			if err := f.Extract(r, size, sink, format.ExtractOptions{}); err != nil {
				t.Fatalf("Extract() error: %v", err)
			}
			if len(sink.Files) != len(tc.want) {
				t.Fatalf("Extract() file count = %d, want %d", len(sink.Files), len(tc.want))
			}
			for name, wantContent := range tc.want {
				got, ok := sink.Files[name]
				if !ok {
					t.Fatalf("missing extracted file %q (got keys: %v)", name, sink.Order)
				}
				if string(got) != wantContent {
					t.Fatalf("file %q mismatch: got %dB, want %dB", name, len(got), len(wantContent))
				}
			}
		})
	}
}

func TestAMGEncryptedChecksumAndTruncation(t *testing.T) {
	f := &Format{}

	// Encrypted archive must probe cleanly and return a clear unsupported error.
	enc := testutil.DecodeGzipBase64(t, amgEncryptedB64)
	if pr := f.Probe(bytes.NewReader(enc), int64(len(enc))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(encrypted) = %+v, want Exact", pr)
	}
	if err := f.Extract(bytes.NewReader(enc), int64(len(enc)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil || !strings.Contains(err.Error(), "encrypted") {
		t.Fatalf("Extract(encrypted) = %v, want encrypted error", err)
	}

	// Corrupt checksum byte must fail verification on Extract.
	corrupt := testutil.DecodeGzipBase64(t, amgGoldenFixtureB64)
	corrupt[amgArchiveHdrSz+17] ^= 0xFF
	if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("Extract(corrupt checksum) = %v, want checksum mismatch", err)
	}

	// Prefix truncation safety across both simple and multi-chunk/comment archives.
	for _, b64 := range []string{amgGoldenFixtureB64, amgSmallNormalB64} {
		raw := testutil.DecodeGzipBase64(t, b64)
		for n := 0; n < len(raw); n++ {
			tr := bytes.NewReader(raw[:n])
			_ = f.Probe(tr, int64(n))
			_, _ = f.List(tr, int64(n), format.ExtractOptions{})
			_ = f.Extract(tr, int64(n), testutil.NewMemorySink(), format.ExtractOptions{})
		}
	}
}
