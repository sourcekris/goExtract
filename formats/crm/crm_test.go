package crm

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestCrM(raw []byte, sampled bool) []byte {
	enc := append([]byte{}, raw...)
	if sampled {
		// Delta-encode so UndoDelta reconstructs raw.
		for i := len(enc) - 1; i > 0; i-- {
			enc[i] -= enc[i-1]
		}
	}

	// Build LSB-first bit stream for CrM! standard mode (1-bit flag=1 + 8-bit literal per byte, backward).
	var bits []uint8
	for i := len(enc) - 1; i >= 0; i-- {
		bits = append(bits, 1)
		b := enc[i]
		for k := 0; k < 8; k++ {
			bits = append(bits, (b>>uint(k))&1)
		}
	}

	// Pack first 16 bits into origBits (with origShift=0 => bufBitsLength=16, bufBitsContent=origBits>>16),
	// and pack remaining bits into bytes stored in reverse before the 6-byte trailer.
	var origLow16 uint32
	for k := 0; k < 16 && k < len(bits); k++ {
		origLow16 |= uint32(bits[k]) << uint(k)
	}
	origBits := origLow16 << 16
	rem := bits[16:]
	var revBytes []byte
	for i := 0; i < len(rem); i += 8 {
		var bv byte
		for k := 0; k < 8 && i+k < len(rem); k++ {
			bv |= rem[i+k] << uint(k)
		}
		revBytes = append([]byte{bv}, revBytes...)
	}

	packedSize := len(revBytes) + 6
	out := make([]byte, 14+packedSize)
	if sampled {
		copy(out[0:4], "Crm!")
	} else {
		copy(out[0:4], "CrM!")
	}
	binary.BigEndian.PutUint32(out[6:10], uint32(len(raw)))
	binary.BigEndian.PutUint32(out[10:14], uint32(packedSize))
	copy(out[14:], revBytes)
	bufOff := 14 + len(revBytes)
	binary.BigEndian.PutUint32(out[bufOff:bufOff+4], origBits)
	binary.BigEndian.PutUint16(out[bufOff+4:bufOff+6], 0)
	return out
}

func TestCRMRoundTripAndSampledDelta(t *testing.T) {
	f := New()
	want := []byte("CRUNCH!")

	for _, sampled := range []bool{false, true} {
		data := buildTestCrM(want, sampled)
		r := bytes.NewReader(data)
		size := int64(len(data))

		if pr := f.Probe(r, size); pr.Confidence != format.ConfidenceExact {
			t.Fatalf("sampled=%v Probe = %+v, want Exact", sampled, pr)
		}
		entries, err := f.List(r, size, format.ExtractOptions{OriginalName: "song.crm"})
		if err != nil || len(entries) != 1 || entries[0].Name != "song" {
			t.Fatalf("sampled=%v List = (%+v, %v)", sampled, entries, err)
		}
		sink := testutil.NewMemorySink()
		if err := f.Extract(r, size, sink, format.ExtractOptions{OriginalName: "song.crm"}); err != nil {
			t.Fatalf("sampled=%v Extract failed: %v", sampled, err)
		}
		if !bytes.Equal(sink.Files["song"], want) {
			t.Fatalf("sampled=%v got %q, want %q", sampled, sink.Files["song"], want)
		}
	}

	if pr := f.Probe(bytes.NewReader([]byte("NOPE\x00\x00\x00\x00\x00\x04\x00\x00\x00\x06123456")), 20); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("Probe(bad) = %+v, want None", pr)
	}
}
