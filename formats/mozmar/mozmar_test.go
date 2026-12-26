package mozmar

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func TestMozMARExtract(t *testing.T) {
	f1 := []byte("updatev3.manifest content")
	f2 := []byte("firefox binary patch payload")

	var arc bytes.Buffer
	arc.WriteString("MAR1")
	arc.Write(make([]byte, 4)) // placeholder index offset
	// Optional MAR v1 signature block: 8B filesize + 4B numSigs=0
	arc.Write(make([]byte, 12))

	off1 := uint32(arc.Len())
	arc.Write(f1)
	off2 := uint32(arc.Len())
	arc.Write(f2)
	idxOff := uint32(arc.Len())

	var idx bytes.Buffer
	writeEnt := func(off, sz uint32, name string) {
		_ = binary.Write(&idx, binary.BigEndian, off)
		_ = binary.Write(&idx, binary.BigEndian, sz)
		_ = binary.Write(&idx, binary.BigEndian, uint32(0o644))
		idx.WriteString(name)
		idx.WriteByte(0)
	}
	writeEnt(off1, uint32(len(f1)), "updatev3.manifest")
	writeEnt(off2, uint32(len(f2)), "bin/updater")

	_ = binary.Write(&arc, binary.BigEndian, uint32(idx.Len()))
	arc.Write(idx.Bytes())

	raw := arc.Bytes()
	binary.BigEndian.PutUint32(raw[4:8], idxOff)
	binary.BigEndian.PutUint64(raw[8:16], uint64(len(raw)))

	f := &Format{}
	if pr := f.Probe(bytes.NewReader(raw), int64(len(raw))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v", pr)
	}
	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil || len(entries) != 2 {
		t.Fatalf("List = (%d, %v)", len(entries), err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if !bytes.Equal(sink.Files["updatev3.manifest"], f1) || !bytes.Equal(sink.Files["bin/updater"], f2) {
		t.Fatalf("extracted MAR files mismatch")
	}
}
