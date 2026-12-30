package ttcomp

import (
	"bytes"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildDCLBinaryLiterals(payload []byte) []byte {
	var out []byte
	out = append(out, 0, 4) // litType=0 (binary), dictBits=4 (1024B)
	var bitbuf uint32
	nbits := 0
	put := func(v uint32, n int) {
		bitbuf |= (v & ((1 << uint(n)) - 1)) << uint(nbits)
		nbits += n
		for nbits >= 8 {
			out = append(out, byte(bitbuf))
			bitbuf >>= 8
			nbits -= 8
		}
	}
	for _, b := range payload {
		put(0, 1)         // literal flag = 0
		put(uint32(b), 8) // 8-bit literal
	}
	// PKWARE DCL EOF symbol (length 519): flag=1, len-code-15 (7 zero bits), extra=0xFF (8 one bits)
	put(1, 1)
	put(0, 7)
	put(0xff, 8)
	if nbits > 0 {
		out = append(out, byte(bitbuf))
	}
	return out
}

func TestTTCompProbeListExtract(t *testing.T) {
	f := New()
	want := []byte("Hello PKWARE DCL Implode (TTComp)!")
	raw := buildDCLBinaryLiterals(want)

	r := bytes.NewReader(raw)
	sz := int64(len(raw))
	if pr := f.Probe(r, sz); pr.Confidence < format.ConfidenceHeuristic {
		t.Fatalf("Probe = %+v, want >= Heuristic", pr)
	}
	ents, err := f.List(r, sz, format.ExtractOptions{OriginalName: "PROG.$XE"})
	if err != nil || len(ents) != 1 || ents[0].Name != "PROG.eXE" {
		t.Fatalf("List = (%+v, %v)", ents, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{OriginalName: "PROG.$XE"}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["PROG.eXE"], want) {
		t.Fatalf("got %q want %q", sink.Files["PROG.eXE"], want)
	}

	// Non-DCL data must be rejected.
	junk := []byte{0x00, 0x06, 0x00, 0xdd, 0x00, 0x04, 0x00, 0x04}
	if pr := f.Probe(bytes.NewReader(junk), int64(len(junk))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("junk Probe = %+v, want None", pr)
	}
}
