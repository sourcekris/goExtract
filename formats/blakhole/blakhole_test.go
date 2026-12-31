package blakhole

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"hash/crc32"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestBH() ([]byte, map[string][]byte) {
	p1 := []byte("Stored BlakHole member!")
	p2 := bytes.Repeat([]byte("Deflated BlakHole payload! "), 20)

	var fb bytes.Buffer
	fw, _ := flate.NewWriter(&fb, flate.DefaultCompression)
	_, _ = fw.Write(p2)
	_ = fw.Close()

	writeEntry := func(buf *bytes.Buffer, name string, method byte, raw, comp []byte) {
		var hdr [fixedHeadSize]byte
		copy(hdr[0:4], magic)
		binary.LittleEndian.PutUint16(hdr[4:6], uint16(fixedHeadSize+len(name)))
		hdr[6] = fixedHeadSize
		hdr[10] = method
		binary.LittleEndian.PutUint32(hdr[15:19], uint32(len(comp)))
		binary.LittleEndian.PutUint32(hdr[19:23], uint32(len(raw)))
		binary.LittleEndian.PutUint32(hdr[23:27], crc32.ChecksumIEEE(raw))
		binary.LittleEndian.PutUint32(hdr[27:31], 0x20)
		binary.LittleEndian.PutUint16(hdr[33:35], uint16(len(name)))
		buf.Write(hdr[:])
		buf.WriteString(name)
		buf.Write(comp)
	}

	var out bytes.Buffer
	writeEntry(&out, "dir/stored.txt", methodStore, p1, p1)
	writeEntry(&out, "deflated.txt", methodDeflate, p2, fb.Bytes())
	return out.Bytes(), map[string][]byte{
		"dir/stored.txt": p1,
		"deflated.txt":   p2,
	}
}

func TestBlakHoleProbeListExtract(t *testing.T) {
	data, want := buildTestBH()
	f := New()
	r := bytes.NewReader(data)
	sz := int64(len(data))

	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want ConfidenceExact", pr)
	}
	entries, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil || len(entries) != 2 {
		t.Fatalf("List = (%+v, %v), want 2 entries", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	for k, w := range want {
		if !bytes.Equal(sink.Files[k], w) {
			t.Fatalf("entry %q mismatch", k)
		}
	}

	// Corrupt CRC must fail Extract.
	bad := append([]byte(nil), data...)
	bad[23] ^= 0xff
	if err := f.Extract(bytes.NewReader(bad), int64(len(bad)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatal("expected CRC-32 error on corrupted BH entry")
	}
}
