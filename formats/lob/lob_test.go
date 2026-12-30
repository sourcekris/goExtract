package lob

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildLOBBMC(raw []byte, passes byte) []byte {
	// Wrap single-pass BMC literal+RLE body: 3 literals "HI!" + 5x 'A'
	body := []byte{0x02, 'H', 'I', '!', 0xfc, 'A'}
	inner := make([]byte, 8+len(body))
	inner[0] = 1 // method 1 (BMC)
	inner[1] = byte(len(raw) >> 16)
	inner[2] = byte(len(raw) >> 8)
	inner[3] = byte(len(raw))
	binary.BigEndian.PutUint32(inner[4:8], uint32(len(body)))
	copy(inner[8:], body)

	if passes == 2 {
		// Second outer BMC pass encoding inner as raw literals.
		outerBody := append([]byte{byte(len(inner) - 1)}, inner...)
		outer := make([]byte, 8+len(outerBody))
		outer[0] = 1
		outer[1] = byte(len(inner) >> 16)
		outer[2] = byte(len(inner) >> 8)
		outer[3] = byte(len(inner))
		binary.BigEndian.PutUint32(outer[4:8], uint32(len(outerBody)))
		copy(outer[8:], outerBody)
		inner = outer
	}

	out := make([]byte, 4+len(inner))
	out[0] = passes
	copy(out[1:4], "LOB")
	copy(out[4:], inner)
	return out
}

func TestLOBSingleAndMultiPass(t *testing.T) {
	want := []byte("HI!AAAAA")
	f := New()

	for _, passes := range []byte{1, 2} {
		data := buildLOBBMC(want, passes)
		r := bytes.NewReader(data)
		size := int64(len(data))

		if pr := f.Probe(r, size); pr.Confidence != format.ConfidenceExact {
			t.Fatalf("passes=%d Probe = %+v, want Exact", passes, pr)
		}
		entries, err := f.List(r, size, format.ExtractOptions{OriginalName: "sample.lob"})
		if err != nil || len(entries) != 1 || entries[0].Name != "sample" {
			t.Fatalf("passes=%d List = (%+v, %v)", passes, entries, err)
		}
		sink := testutil.NewMemorySink()
		if err := f.Extract(r, size, sink, format.ExtractOptions{OriginalName: "sample.lob"}); err != nil {
			t.Fatalf("passes=%d Extract failed: %v", passes, err)
		}
		if !bytes.Equal(sink.Files["sample"], want) {
			t.Fatalf("passes=%d got %q, want %q", passes, sink.Files["sample"], want)
		}
	}

	if pr := f.Probe(bytes.NewReader([]byte("\x04LOB\x01\x00\x00\x04\x00\x00\x00\x02")), 12); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("Probe(invalid passes) = %+v, want None", pr)
	}
}
