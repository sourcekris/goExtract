package grp

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func TestGRPExtract(t *testing.T) {
	d1 := []byte("GAME.CON SCRIPT")
	d2 := []byte("E1L1.MAP DATA")

	var out bytes.Buffer
	out.WriteString("KenSilverman")
	_ = binary.Write(&out, binary.LittleEndian, uint32(2))
	writeEnt := func(name string, sz uint32) {
		var nb [12]byte
		copy(nb[:], name)
		out.Write(nb[:])
		_ = binary.Write(&out, binary.LittleEndian, sz)
	}
	writeEnt("GAME.CON", uint32(len(d1)))
	writeEnt("E1L1.MAP", uint32(len(d2)))
	out.Write(d1)
	out.Write(d2)

	raw := out.Bytes()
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
	if !bytes.Equal(sink.Files["GAME.CON"], d1) || !bytes.Equal(sink.Files["E1L1.MAP"], d2) {
		t.Fatalf("extracted GRP files mismatch")
	}
}
