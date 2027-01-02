package tlzrw1_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/formats/tlzrw1"
	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func TestSyntheticTLZRW1(t *testing.T) {
	var v2 bytes.Buffer
	v2.WriteString("!HZL")
	binary.Write(&v2, binary.LittleEndian, uint32(0))
	v2.WriteString(".TXT")
	f := tlzrw1.New()
	if res := f.Probe(bytes.NewReader(v2.Bytes()), int64(v2.Len())); res.Confidence != format.ConfidenceExact {
		t.Fatalf("v2 Probe = %v, want exact", res.Confidence)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(v2.Bytes()), int64(v2.Len()), sink, format.ExtractOptions{OriginalName: "note.hzl"}); err != nil {
		t.Fatalf("v2 Extract: %v", err)
	}
	if _, ok := sink.Files["note.txt"]; !ok || len(sink.Files) != 1 {
		t.Fatalf("unexpected v2 output: %v", sink.Files)
	}

	var v3 bytes.Buffer
	v3.WriteString("!HZL")
	for _, name := range []string{"CHESS001.DAT", "CHESS002.DAT"} {
		v3.WriteByte(byte(len(name)))
		v3.WriteString(name)
		binary.Write(&v3, binary.LittleEndian, uint16(0x20))
		binary.Write(&v3, binary.LittleEndian, uint16(0))
		binary.Write(&v3, binary.LittleEndian, uint16(0))
		binary.Write(&v3, binary.LittleEndian, uint32(0))
	}
	if res := f.Probe(bytes.NewReader(v3.Bytes()), int64(v3.Len())); res.Confidence != format.ConfidenceExact || res.Variant != "!HZL v3" {
		t.Fatalf("v3 Probe = %+v, want exact !HZL v3", res)
	}
	sink = testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(v3.Bytes()), int64(v3.Len()), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("v3 Extract: %v", err)
	}
	if _, ok1 := sink.Files["CHESS001.DAT"]; !ok1 {
		t.Fatalf("missing CHESS001.DAT in %v", sink.Files)
	}
	if _, ok2 := sink.Files["CHESS002.DAT"]; !ok2 {
		t.Fatalf("missing CHESS002.DAT in %v", sink.Files)
	}
}
