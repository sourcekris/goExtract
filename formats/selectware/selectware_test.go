package selectware

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildSWTItem(dirLevel int16, isDir bool, name string, payload []byte) []byte {
	var rec [46]byte
	binary.LittleEndian.PutUint16(rec[0:2], uint16(dirLevel))
	if isDir {
		rec[23] = 0x10
	} else {
		rec[23] = 0x20
		binary.LittleEndian.PutUint32(rec[28:32], uint32(len(payload)))
	}
	binary.LittleEndian.PutUint16(rec[24:26], 0x4000)
	binary.LittleEndian.PutUint16(rec[26:28], 0x1a21)
	copy(rec[32:45], name)
	if isDir {
		return rec[:]
	}
	return append(rec[:], payload...)
}

func TestSelectWareNestedTreeRoundTrip(t *testing.T) {
	var b bytes.Buffer
	var hdr [44]byte
	copy(hdr[0:], "SelectWare Technologies demo file\n\x1a")
	binary.LittleEndian.PutUint32(hdr[40:44], 65536)
	b.Write(hdr[:])

	b.Write(buildSWTItem(0, false, "ROOT.TXT", []byte("root")))
	b.Write(buildSWTItem(1, true, "SUB1", nil))
	b.Write(buildSWTItem(1, false, "A.TXT", []byte("alpha")))
	b.Write(buildSWTItem(2, true, "DEEP", nil))
	b.Write(buildSWTItem(2, false, "B.TXT", []byte("beta")))
	b.Write(buildSWTItem(1, true, "SUB2", nil))
	b.Write(buildSWTItem(1, false, "C.TXT", []byte("gamma")))
	b.Write(buildSWTItem(0, false, "TAIL.TXT", []byte("tail")))

	f := New()
	r := bytes.NewReader(b.Bytes())
	size := int64(b.Len())

	if pr := f.Probe(r, size); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}

	want := map[string]string{
		"ROOT.TXT":        "root",
		"SUB1/A.TXT":      "alpha",
		"SUB1/DEEP/B.TXT": "beta",
		"SUB2/C.TXT":      "gamma",
		"TAIL.TXT":        "tail",
	}
	for k, v := range want {
		if string(sink.Files[k]) != v {
			t.Errorf("file %q = %q, want %q (all=%+v)", k, sink.Files[k], v, sink.Files)
		}
	}
}
