package xx34

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func encodeXXBlock(data []byte) string {
	var sb strings.Builder
	for i := 0; i < len(data); i += 3 {
		var b [3]byte
		copy(b[:], data[i:])
		sb.WriteByte(xxAlphabet[(b[0]>>2)&0x3f])
		sb.WriteByte(xxAlphabet[((b[0]<<4)|(b[1]>>4))&0x3f])
		sb.WriteByte(xxAlphabet[((b[1]<<2)|(b[2]>>6))&0x3f])
		sb.WriteByte(xxAlphabet[b[2]&0x3f])
	}
	return sb.String()
}

func TestXX34MultiBlock(t *testing.T) {
	f := New()
	want := []byte("XX3402 multi-block archive test payload!")
	part1 := want[:18] // divisible by 3
	part2 := want[18:]

	var doc strings.Builder
	fmt.Fprintf(&doc, "\n*XX3402-%06d-080597--72--85-12345-----TEST-FILE.BIN--1-OF--2\n", len(want))
	doc.WriteString(encodeXXBlock(part1) + "\n")
	doc.WriteString("***** END OF BLOCK 1 *****\n\n")
	fmt.Fprintf(&doc, "*XX3402-%06d-080597--72--85-54321-----TEST-FILE.BIN--2-OF--2\n", len(want))
	doc.WriteString(encodeXXBlock(part2) + "\n")
	doc.WriteString("***** END OF BLOCK 2 *****\n")

	raw := []byte(doc.String())
	r := bytes.NewReader(raw)
	sz := int64(len(raw))
	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	ents, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil || len(ents) != 1 || ents[0].Name != "TEST-FILE.BIN" {
		t.Fatalf("List = (%+v, %v)", ents, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["TEST-FILE.BIN"], want) {
		t.Fatalf("got %q want %q", sink.Files["TEST-FILE.BIN"], want)
	}
}
