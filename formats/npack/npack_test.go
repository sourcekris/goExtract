package npack

import (
	"bytes"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildSampleNPack(payload []byte, trailing []byte) []byte {
	var out bytes.Buffer
	out.WriteString("MSTSM")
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
	for _, b := range payload {
		writeBits(0, 1)
		writeBits(uint32(b), 8)
	}
	writeBits(0x180, 9) // stop code
	if bits > 0 {
		out.WriteByte(cur << (8 - bits))
	}
	out.Write(trailing)
	return out.Bytes()
}

func TestNPackRoundTrip(t *testing.T) {
	// NPack decodes strictly 1 block and ignores trailing bytes.
	data := buildSampleNPack([]byte("NPACK DATA"), []byte{0xde, 0xad, 0xbe, 0xef})
	f := New()
	r := bytes.NewReader(data)
	size := int64(len(data))

	pr := f.Probe(r, size)
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}

	opts := format.ExtractOptions{OriginalName: "setup.npk"}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, opts); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["setup"]) != "NPACK DATA" {
		t.Fatalf("extracted = %q, want %q", sink.Files["setup"], "NPACK DATA")
	}
}

func TestNPackNegativeProbe(t *testing.T) {
	f := New()
	for _, bad := range [][]byte{
		[]byte("MSTSX12345"),
		[]byte("MSTSM"),
		[]byte("MSTSM\x80\x00"),
	} {
		if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
			t.Errorf("Probe(%x) = %+v, want None", bad, pr)
		}
	}
}
