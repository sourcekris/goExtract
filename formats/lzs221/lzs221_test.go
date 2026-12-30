package lzs221

import (
	"bytes"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildSampleLZS221(blocks ...[]byte) []byte {
	var out bytes.Buffer
	out.WriteString("sTaC")
	for _, blk := range blocks {
		var cur byte
		var bits uint
		writeBits := func(v uint32, n uint) {
			for i := int(n) - 1; i >= 0; i-- {
				cur = (cur << 1) | byte((v>>uint(i))&1)
				bits++
				if bits == 8 {
					out.WriteByte(cur)
					cur = 0
					bits = 0
				}
			}
		}
		for _, b := range blk {
			writeBits(0, 1)
			writeBits(uint32(b), 8)
		}
		// End-of-block stop code: 1, 1, 0000000
		writeBits(0x180, 9)
		if bits > 0 {
			out.WriteByte(cur << (8 - bits))
		}
	}
	return out.Bytes()
}

func TestLZS221RoundTrip(t *testing.T) {
	data := buildSampleLZS221([]byte("HELLO "), []byte("LZS221!"))
	f := New()
	r := bytes.NewReader(data)
	size := int64(len(data))

	pr := f.Probe(r, size)
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}

	opts := format.ExtractOptions{OriginalName: "readme.txt.lzs"}
	entries, err := f.List(r, size, opts)
	if err != nil || len(entries) != 1 || entries[0].Name != "readme.txt" || entries[0].Size != 13 {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, opts); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["readme.txt"]) != "HELLO LZS221!" {
		t.Fatalf("extracted = %q, want %q", sink.Files["readme.txt"], "HELLO LZS221!")
	}
}

func TestLZS221NegativeProbe(t *testing.T) {
	f := New()
	for _, bad := range [][]byte{
		[]byte("NOPE123456"),
		[]byte("sTaC"),
		[]byte("sTaC\x80\x00"), // invalid 11-bit zero offset
	} {
		if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
			t.Errorf("Probe(%x) = %+v, want None", bad, pr)
		}
	}
}
