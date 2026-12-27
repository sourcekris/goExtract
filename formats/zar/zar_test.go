package zar

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildZAR(name string, dclPayload []byte, negateSize bool) []byte {
	var out bytes.Buffer
	out.Write(dclPayload)
	out.WriteByte(byte(0x80 + len(name)))
	out.WriteString(name)
	sz := int32(len(dclPayload))
	if negateSize {
		sz = -sz
	}
	_ = binary.Write(&out, binary.LittleEndian, uint32(sz))
	out.Write([]byte{0x00, 0x00, 0x00, 0x00})
	out.WriteString(footerMagic)
	return out.Bytes()
}

func TestZARSignedNegativeSize(t *testing.T) {
	f := &Format{}
	// Valid PKWARE DCL Implode stream decoding to "ZAR".
	dclPayload := []byte{0x01, 0x06, 0x20, 0x22, 0xe6, 0x04, 0xfc, 0x03, 0x81}
	want := []byte("ZAR")

	for _, neg := range []bool{false, true} {
		arc := buildZAR("BIN.DAT", dclPayload, neg)
		r := bytes.NewReader(arc)
		if pr := f.Probe(r, int64(len(arc))); pr.Confidence != format.ConfidenceExact {
			t.Fatalf("Probe(neg=%v) = %+v, want ConfidenceExact", neg, pr)
		}
		sink := testutil.NewMemorySink()
		if err := f.Extract(r, int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
			t.Fatalf("Extract(neg=%v) error: %v", neg, err)
		}
		if !bytes.Equal(sink.Files["BIN.DAT"], want) {
			t.Fatalf("payload(neg=%v) = %q, want %q", neg, sink.Files["BIN.DAT"], want)
		}
	}
}
