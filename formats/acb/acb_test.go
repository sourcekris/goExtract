package acb_test

import (
	"bytes"
	"testing"

	"github.com/sourcekris/goExtract/formats/acb"
	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func TestACBGoldenFixture(t *testing.T) {
	data := testutil.DecodeGzipBase64(t, "H4sIAACF0WEAA+Nq4GDosSx+OvP57Ps8j/mCX3MBABFWmRcSAAAA")
	f := &acb.Format{}
	r := bytes.NewReader(data)
	sz := int64(len(data))

	pr := f.Probe(r, sz)
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "2.00c NORMAL" {
		t.Fatalf("Probe(ACB) = %+v, want Exact variant '2.00c NORMAL'", pr)
	}

	entries, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List(ACB) error: %v", err)
	}
	if len(entries) != 1 || entries[0].Name != "0" || entries[0].Size != 260 {
		t.Fatalf("unexpected List entries: %+v", entries)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(ACB) error: %v", err)
	}
	got := sink.Files["0"]
	want := "ACB" + string(bytes.Repeat([]byte{'A'}, 257))
	if string(got) != want {
		t.Fatalf("Extract(ACB) '0' = %q (len %d), want %q (len %d)", string(got), len(got), want, len(want))
	}
}

func TestACBRejectionAndTruncationSafety(t *testing.T) {
	f := &acb.Format{}
	data := testutil.DecodeGzipBase64(t, "H4sIAACF0WEAA+Nq4GDosSx+OvP57Ps8j/mCX3MBABFWmRcSAAAA")

	// Truncated prefixes must never panic.
	for i := 0; i < len(data); i++ {
		tr := bytes.NewReader(data[:i])
		_ = f.Probe(tr, int64(i))
		_ = f.Extract(tr, int64(i), testutil.NewMemorySink(), format.ExtractOptions{})
	}

	// Random/unrelated buffers must not probe as ACB.
	for _, buf := range [][]byte{
		[]byte("PK\x03\x04\x14\x00\x00\x00\x08\x00hello world"),
		[]byte("UC2\x1a\x64\x00\x00\x00\x38\xc4\xb2\x01"),
		bytes.Repeat([]byte{0x0a, 0x80, 0x08}, 20),
	} {
		if pr := f.Probe(bytes.NewReader(buf), int64(len(buf))); pr.Confidence != format.ConfidenceNone {
			t.Errorf("false positive Probe on %x: %+v", buf[:8], pr)
		}
	}
}
