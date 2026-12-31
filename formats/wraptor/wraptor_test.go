package wraptor

import (
	"bytes"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

type bitWriter struct {
	buf  []byte
	cur  byte
	bits uint
}

func (w *bitWriter) put(val, n uint) {
	for i := int(n) - 1; i >= 0; i-- {
		w.cur = (w.cur << 1) | byte((val>>uint(i))&1)
		w.bits++
		if w.bits == 8 {
			w.buf = append(w.buf, w.cur)
			w.cur = 0
			w.bits = 0
		}
	}
}

func (w *bitWriter) flush() []byte {
	if w.bits > 0 {
		w.buf = append(w.buf, w.cur<<(8-w.bits))
	}
	return w.buf
}

func buildTestWRAptor() ([]byte, []byte) {
	// Encode "ABABAB": literal 'A', literal 'B', match offset=1 len=4, EOF (bit 1, off 0, bit 0).
	var bw bitWriter
	bw.put(0, 1)
	bw.put('A', 8)
	bw.put(0, 1)
	bw.put('B', 8)
	bw.put(1, 1) // match
	bw.put(1, 8) // offset 1 -> index 0
	bw.put(4, 5) // len 4 -> "ABAB"
	bw.put(1, 1) // control
	bw.put(0, 8) // offset 0
	bw.put(0, 1) // EOF

	var out bytes.Buffer
	out.WriteString(magic)
	out.WriteString("HELLO")
	out.WriteByte(0)
	out.WriteByte(typePRG)
	out.Write(bw.flush())
	out.Write([]byte{0x00, 0x00}) // 2-byte trailing checksum
	return out.Bytes(), []byte("ABABAB")
}

func TestWRAptorProbeListExtract(t *testing.T) {
	data, want := buildTestWRAptor()
	f := New()
	r := bytes.NewReader(data)
	sz := int64(len(data))

	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want ConfidenceExact", pr)
	}
	entries, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil || len(entries) != 1 || entries[0].Name != "HELLO.prg" {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["HELLO.prg"], want) {
		t.Fatalf("HELLO.prg = %q, want %q", sink.Files["HELLO.prg"], want)
	}

	// Reject invalid file type byte.
	bad := append([]byte(nil), data...)
	bad[10] = 9
	if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone on invalid type byte, got %+v", pr)
	}
}
