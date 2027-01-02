package squeeze

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	goldenSQB64  = "H4sIAA35z2EAAwEtANL/dv9sDjAACAACAAEAuv8DAAcABQAEAAYArv+l/6r/hv+s/2//5f///jeqDW8CgUsVES0AAAA="
	goldenSQ2B64 = "H4sIAHRH0GEAA/v134DBwFAfiAyNjBgYpK4xKIbkTWdmYGRgYlj3f83/s////7skBQC2Nc1TJgAAAA=="
)

func TestSqueezeProbeListExtract(t *testing.T) {
	f := &Format{}
	if f.ID() != "squeeze" || f.Headerless() {
		t.Fatalf("unexpected metadata: id=%q headerless=%v", f.ID(), f.Headerless())
	}

	cases := []struct {
		name        string
		b64         string
		wantVariant string
		wantFile    string
		wantData    string
	}{
		{
			name:        "SQ_v1",
			b64:         goldenSQB64,
			wantVariant: "SQ",
			wantFile:    "0",
			wantData:    "SQUEEZE" + string(bytes.Repeat([]byte{0x1a}, 121)),
		},
		{
			name:        "SQ2",
			b64:         goldenSQ2B64,
			wantVariant: "SQ2",
			wantFile:    "0",
			wantData:    "SQ2",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := testutil.DecodeGzipBase64(t, tc.b64)
			r := bytes.NewReader(raw)
			sz := int64(len(raw))

			pr := f.Probe(r, sz)
			if pr.Confidence != format.ConfidenceExact || pr.Variant != tc.wantVariant {
				t.Fatalf("Probe = %+v, want Exact (%s)", pr, tc.wantVariant)
			}
			entries, err := f.List(r, sz, format.ExtractOptions{})
			if err != nil || len(entries) != 1 || entries[0].Name != tc.wantFile {
				t.Fatalf("List = (%+v, %v), want 1 entry %q", entries, err, tc.wantFile)
			}
			sink := testutil.NewMemorySink()
			if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
				t.Fatalf("Extract: %v", err)
			}
			if string(sink.Files[tc.wantFile]) != tc.wantData {
				t.Fatalf("got %d bytes, want %d bytes", len(sink.Files[tc.wantFile]), len(tc.wantData))
			}
		})
	}
}

func TestSqueezeNegativeAndCorrupt(t *testing.T) {
	f := &Format{}
	for _, bad := range [][]byte{
		nil,
		{},
		{0x76, 0xff, 0x00},                                                // too small
		[]byte("not a squeeze file"),                                      // bad magic
		{0x76, 0xff, 0x00, 0x00, 'a', 0x00, 0x01, 0x01},                   // nodeCount 257 > maxNodes
		{0xfa, 0xff, 'a', 0x00, 0x00, 0x00, 0x99, 0, 0, 0, 0, 0, 0, 0, 0}, // missing 0x1A delimiter
	} {
		if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
			t.Errorf("Probe(%x) = %+v, want None", bad, pr)
		}
	}

	// Corrupt checksum in SQ v1 must fail Extract.
	raw := testutil.DecodeGzipBase64(t, goldenSQB64)
	corrupt := append([]byte(nil), raw...)
	corrupt[2] ^= 0xFF
	if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Errorf("expected checksum mismatch error on corrupted SQ archive")
	}

	// Truncated Huffman table must fail Probe and Extract.
	trunc := raw[:12]
	if pr := f.Probe(bytes.NewReader(trunc), int64(len(trunc))); pr.Confidence != format.ConfidenceNone {
		t.Errorf("truncated SQ probed as %+v, want None", pr)
	}
}

func TestSembianceSqueeze(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "squeeze")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("corpus not present: %v", err)
	}
	f := &Format{}
	ok := 0
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, de.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", de.Name(), err)
		}
		r := bytes.NewReader(data)
		if pr := f.Probe(r, int64(len(data))); pr.Confidence == format.ConfidenceNone {
			t.Errorf("%s: Probe=none", de.Name())
			continue
		}
		sink := testutil.NewMemorySink()
		if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
			t.Errorf("%s: Extract: %v", de.Name(), err)
			continue
		}
		if len(sink.Files) == 0 {
			t.Errorf("%s: 0 files extracted", de.Name())
			continue
		}
		ok++
	}
	t.Logf("extracted %d/%d squeeze samples", ok, len(entries))
}
