package kgb

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

// encodeTestKGB is a test-only PAQ6v2 encoder mirroring KGB_archiver/posix.cc
// so we can verify bit-exact multi-file decompression across levels 0..5.
func encodeTestKGB(mem int, files []struct {
	Name string
	Data []byte
}) []byte {
	var out bytes.Buffer
	fmt.Fprintf(&out, "KGB_arch -%d\r\n", mem)
	for _, f := range files {
		fmt.Fprintf(&out, "%d\t%s\r\n", len(f.Data), f.Name)
	}
	out.Write([]byte{0x1a, '\f', 0x00})

	pred := newPredictor(mem)
	var x1 uint32 = 0
	var x2 uint32 = 0xffffffff

	encodeBit := func(y int) {
		p := pred.prob()*(4096/pscale) + 2048/pscale
		xdiff := x2 - x1
		xmid := x1
		if xdiff >= 0x4000000 {
			xmid += (xdiff >> 12) * p
		} else if xdiff >= 0x100000 {
			xmid += ((xdiff >> 6) * p) >> 6
		} else {
			xmid += (xdiff * p) >> 12
		}
		if y != 0 {
			x2 = xmid
		} else {
			x1 = xmid + 1
		}
		pred.update(y)
		for ((x1 ^ x2) & 0xff000000) == 0 {
			out.WriteByte(byte(x2 >> 24))
			x1 <<= 8
			x2 = (x2 << 8) + 255
		}
	}

	for _, f := range files {
		for _, b := range f.Data {
			for i := 7; i >= 0; i-- {
				encodeBit(int((b >> uint(i)) & 1))
			}
		}
	}

	// Flush arithmetic encoder.
	for ((x1 ^ x2) & 0xff000000) == 0 {
		out.WriteByte(byte(x2 >> 24))
		x1 <<= 8
		x2 = (x2 << 8) + 255
	}
	out.WriteByte(byte(x2 >> 24))
	return out.Bytes()
}

func TestKGBMultiLevelRoundTrip(t *testing.T) {
	// Include text (word/sparse/char models), repeating tabular records (record model),
	// and x86 0xE8 relative CALL instructions (exe model).
	exeSample := []byte{
		0x55, 0x89, 0xe5,
		0xe8, 0x10, 0x00, 0x00, 0x00,
		0x90, 0x90, 0x90, 0x90,
		0xe8, 0x04, 0x00, 0x00, 0x00,
		0xe8, 0xf0, 0xff, 0xff, 0xff,
		0xc9, 0xc3,
	}
	files := []struct {
		Name string
		Data []byte
	}{
		{Name: "notes.txt", Data: []byte(strings.Repeat("The quick brown fox jumps over the lazy dog. ", 6))},
		{Name: "table.dat", Data: []byte(strings.Repeat("A01B02C03D04", 12))},
		{Name: "code.bin", Data: bytes.Repeat(exeSample, 4)},
	}

	f := &Format{}
	// Test levels 0..5: exercises single-mixer (0..4), dual-mixer + CM1 (5),
	// SSE (1+), MatchModel (2+), ExeModel (3+), Record/Sparse/Analog/Word (4+).
	for mem := 0; mem <= 5; mem++ {
		t.Run(fmt.Sprintf("level_%d", mem), func(t *testing.T) {
			arc := encodeTestKGB(mem, files)
			r := bytes.NewReader(arc)

			pr := f.Probe(r, int64(len(arc)))
			wantVar := fmt.Sprintf("level-%d", mem)
			if pr.Confidence != format.ConfidenceExact || pr.Variant != wantVar {
				t.Fatalf("Probe = %+v, want Exact %q", pr, wantVar)
			}

			sink := testutil.NewMemorySink()
			if err := f.Extract(r, int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
				t.Fatalf("Extract level %d failed: %v", mem, err)
			}
			for _, want := range files {
				got, ok := sink.Files[want.Name]
				if !ok {
					t.Fatalf("missing file %q", want.Name)
				}
				if !bytes.Equal(got, want.Data) {
					t.Fatalf("level %d file %q content mismatch (got %d bytes, want %d bytes)", mem, want.Name, len(got), len(want.Data))
				}
			}
		})
	}
}
