package powerpacker

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestPP20(raw []byte) []byte {
	// Encode up to 6 literals using PP20 backward bit stream (flag=0 + 2-bit cascade + 8-bit literals).
	// Note readBits(n) reads n bits LSB-first and reverses them (RotateBits), so we append
	// MSB-first bits of each field into the LSB bit sequence.
	var bits []uint8
	emitMSB := func(v uint32, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, uint8((v>>uint(i))&1))
		}
	}
	emitMSB(0, 1) // literal block flag
	rem := len(raw) - 1
	for rem >= 3 {
		emitMSB(3, 2)
		rem -= 3
	}
	emitMSB(uint32(rem), 2)
	for i := len(raw) - 1; i >= 0; i-- {
		emitMSB(uint32(raw[i]), 8)
	}

	// Pack LSB bits into 32-bit BE words stored in reverse order.
	var words []uint32
	for i := 0; i < len(bits); i += 32 {
		var w uint32
		for k := 0; k < 32 && i+k < len(bits); k++ {
			w |= uint32(bits[i+k]) << uint(k)
		}
		words = append([]uint32{w}, words...)
	}

	out := make([]byte, 8+len(words)*4+4)
	copy(out[0:4], "PP20")
	binary.BigEndian.PutUint32(out[4:8], 0x090a0c0d)
	for i, w := range words {
		binary.BigEndian.PutUint32(out[8+i*4:12+i*4], w)
	}
	binary.BigEndian.PutUint32(out[len(out)-4:], uint32(len(raw))<<8)
	return out
}

func TestPowerPackerRoundTrip(t *testing.T) {
	f := New()
	want := []byte("PP20")
	data := buildTestPP20(want)
	r := bytes.NewReader(data)
	size := int64(len(data))

	if pr := f.Probe(r, size); pr.Confidence != format.ConfidenceExact || pr.Variant != "PP20" {
		t.Fatalf("Probe = %+v, want Exact PP20", pr)
	}
	entries, err := f.List(r, size, format.ExtractOptions{OriginalName: "mod.pp"})
	if err != nil || len(entries) != 1 || entries[0].Name != "mod" {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, format.ExtractOptions{OriginalName: "mod.pp"}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["mod"], want) {
		t.Fatalf("got %q, want %q", sink.Files["mod"], want)
	}

	// Invalid efficiency table must fail Probe.
	bad := append([]byte{}, data...)
	bad[4] = 0xff
	if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("Probe(bad mode) = %+v, want None", pr)
	}
}
