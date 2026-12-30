package stc

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestS404(raw []byte) []byte {
	// S404 (Gen 8) MSB-first bitstream: for each literal byte (written backward),
	// emit 1-bit cntTree code 0 (idx=0x80 -> 1 literal) followed by 8 MSB bits of the byte.
	var bits []uint8
	for i := len(raw) - 1; i >= 0; i-- {
		bits = append(bits, 0)
		b := raw[i]
		for k := 7; k >= 0; k-- {
			bits = append(bits, (b>>uint(k))&1)
		}
	}

	// First bitCount bits go in the high bits of initial BE16 word `val`;
	// remaining bits are packed MSB-first into BE16 words stored in reverse before `modeBits`.
	bitCount := len(bits) % 16
	if bitCount == 0 {
		bitCount = 16
	}
	var initVal uint16
	for k := 0; k < bitCount; k++ {
		initVal = (initVal << 1) | uint16(bits[k])
	}
	initVal <<= uint(16 - bitCount)

	rem := bits[bitCount:]
	var revWords []uint16
	for i := 0; i < len(rem); i += 16 {
		var w uint16
		for k := 0; k < 16 && i+k < len(rem); k++ {
			w = (w << 1) | uint16(rem[i+k])
		}
		revWords = append([]uint16{w}, revWords...)
	}

	bodyLen := len(revWords)*2 + 6 // revWords + modeBits(2) + initVal(2) + bitCount(2)
	out := make([]byte, 16+bodyLen)
	copy(out[0:4], "S404")
	binary.BigEndian.PutUint32(out[8:12], uint32(len(raw)))
	binary.BigEndian.PutUint32(out[12:16], uint32(bodyLen-2))
	pos := 16
	for _, w := range revWords {
		binary.BigEndian.PutUint16(out[pos:pos+2], w)
		pos += 2
	}
	binary.BigEndian.PutUint16(out[pos:pos+2], 12) // modeBits in [10..14]
	pos += 2
	binary.BigEndian.PutUint16(out[pos:pos+2], initVal)
	pos += 2
	binary.BigEndian.PutUint16(out[pos:pos+2], uint16(bitCount))
	return out
}

func TestStoneCrackerS404RoundTrip(t *testing.T) {
	f := New()
	want := []byte("S404")
	data := buildTestS404(want)
	r := bytes.NewReader(data)
	size := int64(len(data))

	if pr := f.Probe(r, size); pr.Confidence != format.ConfidenceExact || pr.Variant != "S404" {
		t.Fatalf("Probe = %+v, want Exact S404", pr)
	}
	entries, err := f.List(r, size, format.ExtractOptions{OriginalName: "demo.s404"})
	if err != nil || len(entries) != 1 || entries[0].Name != "demo" {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, format.ExtractOptions{OriginalName: "demo.s404"}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["demo"], want) {
		t.Fatalf("got %q, want %q", sink.Files["demo"], want)
	}

	// Random garbage must not false-positive on Gen 1/2 heuristics.
	junk := []byte{0x01, 0x02, 0x03, 0x0a, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x08, 0x05, 0x05, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22}
	if pr := f.Probe(bytes.NewReader(junk), int64(len(junk))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("Probe(junk) = %+v, want None", pr)
	}
}
