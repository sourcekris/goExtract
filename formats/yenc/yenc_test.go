package yenc

import (
	"bytes"
	"fmt"
	"hash/crc32"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func encodeYEnc(name string, payload []byte) []byte {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "=ybegin line=128 size=%d name=%s\r\n", len(payload), name)
	for _, b := range payload {
		c := b + 42
		if c == 0x00 || c == '\n' || c == '\r' || c == '=' {
			buf.WriteByte('=')
			buf.WriteByte(c + 64)
		} else {
			buf.WriteByte(c)
		}
	}
	fmt.Fprintf(&buf, "\r\n=yend size=%d crc32=%08x\r\n", len(payload), crc32.ChecksumIEEE(payload))
	return buf.Bytes()
}

func TestYEncProbeListExtract(t *testing.T) {
	f := New()
	want := []byte("Hello yEnc!\x00\r\n=special bytes\xd6\xff")
	raw := encodeYEnc("sample file.bin", want)

	r := bytes.NewReader(raw)
	sz := int64(len(raw))
	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	ents, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil || len(ents) != 1 || ents[0].Name != "sample file.bin" {
		t.Fatalf("List = (%+v, %v)", ents, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["sample file.bin"], want) {
		t.Fatalf("got %x want %x", sink.Files["sample file.bin"], want)
	}
}
