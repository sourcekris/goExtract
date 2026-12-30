package foxsqz

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func TestFoxSQZStore(t *testing.T) {
	f := New()
	want := []byte("Hello, FoxSQZ!\n")
	name := "HELLO.TXT"

	var buf bytes.Buffer
	var hdr [archHdrLen]byte
	copy(hdr[:], magic)
	buf.Write(hdr[:])

	var mh [23]byte
	mh[0] = 0xeb
	mh[1] = 0 // Store
	binary.LittleEndian.PutUint32(mh[3:7], uint32(len(want)))
	binary.LittleEndian.PutUint32(mh[7:11], uint32(len(want)))
	binary.LittleEndian.PutUint16(mh[21:23], uint16(len(name)))
	buf.Write(mh[:])
	buf.WriteString(name)
	buf.Write(want)
	buf.WriteByte(0xfe) // EOF

	r := bytes.NewReader(buf.Bytes())
	sz := int64(buf.Len())
	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	ents, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil || len(ents) != 1 || ents[0].Name != "HELLO.TXT" {
		t.Fatalf("List = (%+v, %v)", ents, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["HELLO.TXT"], want) {
		t.Fatalf("got %q want %q", sink.Files["HELLO.TXT"], want)
	}
}
